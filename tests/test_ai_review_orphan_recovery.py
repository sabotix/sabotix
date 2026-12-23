import unittest
from datetime import datetime, timezone, timedelta
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("TESTING", "1")

from app import create_app
from models import db
from models.dashboard import AIReview, AIReviewJob
from models.native import NativeFinding, NativeTest, NativeEnvironment, NativeProject, NativeProduct
from services.ai_review_service import (
    recover_orphaned_pending_reviews,
    run_job,
)

from tests import pg_support


class TestAIReviewOrphanRecovery(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        db.session.rollback()
        db.session.remove()
        self.ctx.pop()

    def test_recover_orphaned_pending_reviews(self):
        now = datetime.now(timezone.utc)
        old_time = now - timedelta(hours=2)

        # 1. Orphaned pending review (older than 30 min, no job)
        rev1 = AIReview(
            finding_id=9001, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            user_name='AI-Review-Bot', verdict='pending', reasoning='Evaluating...',
            created_at=old_time,
        )
        db.session.add(rev1)

        # 2. Fresh pending review (< 30 min, no job yet)
        rev2 = AIReview(
            finding_id=9002, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            user_name='AI-Review-Bot', verdict='pending', reasoning='Evaluating...',
            created_at=now,
        )
        db.session.add(rev2)

        # 3. Old pending review, BUT has an active queued job
        rev3 = AIReview(
            finding_id=9003, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            user_name='AI-Review-Bot', verdict='pending', reasoning='Evaluating...',
            created_at=old_time,
        )
        db.session.add(rev3)
        db.session.flush()

        job3 = AIReviewJob(
            finding_id=9003, flow='AUTO_TRIAGE', status=AIReviewJob.STATUS_QUEUED,
            review_id=rev3.id, user_email='system@ai-review',
        )
        db.session.add(job3)

        # 4. Old pending review, but job is in terminal 'succeeded' state (should be recovered!)
        rev4 = AIReview(
            finding_id=9004, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            user_name='AI-Review-Bot', verdict='pending', reasoning='Evaluating...',
            created_at=old_time,
        )
        db.session.add(rev4)
        db.session.flush()

        job4 = AIReviewJob(
            finding_id=9004, flow='AUTO_TRIAGE', status=AIReviewJob.STATUS_SUCCEEDED,
            review_id=rev4.id, user_email='system@ai-review',
        )
        db.session.add(job4)
        db.session.commit()

        # Run watchdog
        recovered = recover_orphaned_pending_reviews(self.app, max_age_seconds=1800)
        self.assertEqual(recovered, 2)  # rev1 and rev4

        db.session.expire_all()
        # rev1 -> failed
        self.assertEqual(db.session.get(AIReview, rev1.id).verdict, 'failed')
        self.assertIn("interrupted or orphaned", db.session.get(AIReview, rev1.id).reasoning)

        # rev2 -> still pending (fresh)
        self.assertEqual(db.session.get(AIReview, rev2.id).verdict, 'pending')

        # rev3 -> still pending (has active queued job)
        self.assertEqual(db.session.get(AIReview, rev3.id).verdict, 'pending')

        # rev4 -> failed (job is succeeded, review was abandoned)
        self.assertEqual(db.session.get(AIReview, rev4.id).verdict, 'failed')

    def _create_finding(self, title="test-finding"):
        from datetime import date
        from models.native import NativeProduct, NativeProject, NativeEnvironment, NativeScanTool, NativeTest, NativeFinding
        pt = db.session.query(NativeProduct).first()
        if pt is None:
            pt = NativeProduct(name="Portfolio")
            db.session.add(pt)
            db.session.flush()
            proj = NativeProject(name="App", prod_type_id=pt.id)
            db.session.add(proj)
            db.session.flush()
            env = NativeEnvironment(name="dev", product_id=proj.id)
            db.session.add(env)
            db.session.flush()
            tool = NativeScanTool(name="SARIF")
            db.session.add(tool)
            db.session.flush()
            self._test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(self._test)
            db.session.flush()
        f = NativeFinding(
            test_id=self._test.id, title=title, severity="High",
            date=date.today(), file_path="app.py", line=10, active=True,
            false_p=False, duplicate=False, risk_accepted=False, out_of_scope=False,
            risk_level="medium",
        )
        db.session.add(f)
        db.session.commit()
        return f

    def test_run_job_skipped_resolves_pending_review(self):
        from unittest.mock import patch
        finding = self._create_finding("skip-finding")

        from services import ai_review_jobs
        ev_fp = ai_review_jobs.evidence_fingerprint(finding)

        rev = AIReview(
            finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            user_name='AI-Review-Bot', verdict='pending', reasoning='Evaluating...',
        )
        db.session.add(rev)
        db.session.flush()

        job = AIReviewJob(
            finding_id=finding.id, flow='AUTO_TRIAGE', status=AIReviewJob.STATUS_QUEUED,
            review_id=rev.id, user_email='system@ai-review',
            evidence_fingerprint=ev_fp,
        )
        db.session.add(job)
        db.session.commit()

        with patch('services.ai_review_service._run_auto_triage_job', return_value='skipped'):
            outcome = run_job(self.app, job.id)

        self.assertEqual(outcome, 'skipped')
        db.session.expire_all()
        # Job marked succeeded
        self.assertEqual(db.session.get(AIReviewJob, job.id).status, AIReviewJob.STATUS_SUCCEEDED)
        # Review marked scope_disabled, not left as pending
        self.assertEqual(db.session.get(AIReview, rev.id).verdict, 'scope_disabled')

    def test_watchdog_leaves_a_job_that_is_waiting_out_its_backoff(self):
        """STATUS_FAILED is a retryable failure waiting on next_attempt_at, not
        a finished one — claim_batch() takes it again when it comes due.

        The watchdog used to read only QUEUED/RUNNING as "in flight", so a
        review whose job had failed twice and entered the final 1800s backoff
        got resolved to 'failed' while that retry was still scheduled. Nothing
        touches AIReview.verdict on the mark_failed() path, so the row is
        legitimately still 'pending' for the whole backoff, and the last one is
        long enough to age the row past a 30-minute cutoff.
        """
        now = datetime.now(timezone.utc)

        rev = AIReview(
            finding_id=9101, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            user_name='AI-Review-Bot', verdict='pending', reasoning='Evaluating...',
            created_at=now - timedelta(minutes=35),
        )
        db.session.add(rev)
        db.session.flush()

        db.session.add(AIReviewJob(
            finding_id=9101, flow='AUTO_TRIAGE', status=AIReviewJob.STATUS_FAILED,
            review_id=rev.id, user_email='system@ai-review',
            attempts=2, next_attempt_at=now + timedelta(minutes=5),
            last_error='provider timeout (attempt 2)',
        ))
        db.session.commit()

        self.assertEqual(recover_orphaned_pending_reviews(self.app, max_age_seconds=1800), 0)
        db.session.expire_all()
        self.assertEqual(db.session.get(AIReview, rev.id).verdict, 'pending')
        # The model's own error stays on the job rather than being overwritten
        # by the watchdog's generic "orphaned" text.
        self.assertEqual(db.session.get(AIReview, rev.id).reasoning, 'Evaluating...')

    def test_watchdog_recovers_reviews_whose_job_is_terminal(self):
        """The mirror of the case above: a job in a state that will never run
        again without an explicit requeue() leaves its review genuinely
        stranded, and every one of those states has to be recovered."""
        now = datetime.now(timezone.utc)
        old = now - timedelta(hours=2)

        terminal = [
            AIReviewJob.STATUS_DEAD_LETTER,
            AIReviewJob.STATUS_SUPERSEDED,
            AIReviewJob.STATUS_MANUAL_REVIEW,
        ]
        review_ids = []
        for offset, status in enumerate(terminal):
            fid = 9200 + offset
            rev = AIReview(
                finding_id=fid, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                user_name='AI-Review-Bot', verdict='pending', reasoning='Evaluating...',
                created_at=old,
            )
            db.session.add(rev)
            db.session.flush()
            review_ids.append(rev.id)
            db.session.add(AIReviewJob(
                finding_id=fid, flow='AUTO_TRIAGE', status=status,
                review_id=rev.id, user_email='system@ai-review',
            ))
        db.session.commit()

        self.assertEqual(
            recover_orphaned_pending_reviews(self.app, max_age_seconds=1800), len(terminal))
        db.session.expire_all()
        for rid in review_ids:
            self.assertEqual(db.session.get(AIReview, rid).verdict, 'failed')

    def test_live_statuses_is_the_complement_of_terminal(self):
        """Guards the split itself: every status the model defines is either
        live or terminal, so a status added later cannot quietly fall outside
        both and get whatever behaviour the first caller happens to give it."""
        from services.ai_review_jobs import live_statuses

        all_statuses = {
            v for k, v in vars(AIReviewJob).items()
            if k.startswith('STATUS_') and isinstance(v, str)
        }
        terminal = {
            AIReviewJob.STATUS_SUCCEEDED, AIReviewJob.STATUS_DEAD_LETTER,
            AIReviewJob.STATUS_SUPERSEDED, AIReviewJob.STATUS_MANUAL_REVIEW,
        }
        self.assertEqual(set(live_statuses()) | terminal, all_statuses)
        self.assertEqual(set(live_statuses()) & terminal, set())
