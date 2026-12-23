"""AI-MISSING-ROWS-01: an auto-triage job never says succeeded about a review row that does not exist.

Production, 2026-10-25: a ZAP baseline (test 11241) brought three Medium findings, 255006-255008 ("Content Security
Policy (CSP) Header Not Set", empty `file_path`, `dast_evidence` with uri and method). Their AUTO_TRIAGE jobs
21108-21110 finished in about 0.25 s as `succeeded` with `review_id` 247042-247044, and `ai_review` had no such rows:
`_review_one_batch_finding` found neither a source line nor package metadata, deleted the pending placeholder the
import had created for the job (`_clear_pending_placeholder`), returned 'skipped', and `run_job` filed the job as
succeeded. The finding page then said "Not yet reviewed".

The fix: such a finding is not AI-reviewable (as `_perform_review` already says), so its own row is resolved to
`not_applicable` with the reason, the job ends `manual_review` with the same reason, and both are written in one
commit. A job whose row is gone is never filed as succeeded.

Plan: internal plan.
"""
import os
import sys
import unittest
from datetime import date
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support  # noqa: E402

ZAP_EVIDENCE = {"uri": "https://app.example.test/login", "method": "GET"}


def _hierarchy(db, *, tool_name="ZAP Scan"):
    from models.native import (NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
                               NativeScanTool, NativeTest)
    pt = NativeProduct(name="Type for Prod A")
    db.session.add(pt); db.session.flush()
    prod = NativeProject(name="Prod A", prod_type_id=pt.id)
    db.session.add(prod); db.session.flush()
    eng = NativeEngagement(name="Proj for Prod A", product_id=prod.id)
    db.session.add(eng); db.session.flush()
    env = NativeEnvironment(name="dev", project_id=eng.id, product_id=prod.id)
    db.session.add(env); db.session.flush()
    tool = NativeScanTool(name=tool_name)
    db.session.add(tool); db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test); db.session.flush()
    return test


def _dast_finding(db, test_id):
    """Shaped like finding 255006: Medium, no file path, no line, no package, DAST evidence."""
    from models.native import NativeFinding
    f = NativeFinding(test_id=test_id, title="Content Security Policy (CSP) Header Not Set", severity="Medium",
                      date=date.today(), file_path="", line=None, component_name=None, active=True,
                      risk_level="medium", dast_evidence=dict(ZAP_EVIDENCE),
                      description="Content Security Policy (CSP) is an added layer of security.")
    db.session.add(f); db.session.flush()
    return f


class _DbCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        settings = self.app.config["SETTINGS_SERVICE"]
        settings.set("OPENAI_API_KEY", "fake-key-for-test")
        settings.set("AI_REVIEW_ENABLED", "1")
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _rows_and_jobs(self, finding_id):
        from models.dashboard import AIReview, AIReviewJob
        self.db.session.expire_all()
        rows = self.db.session.query(AIReview).filter_by(finding_id=finding_id).all()
        jobs = self.db.session.query(AIReviewJob).filter_by(finding_id=finding_id).all()
        return rows, jobs

    def _succeeded_jobs_without_row(self):
        """The organizer's production check, run against the test schema."""
        from sqlalchemy import text
        return self.db.session.execute(text(
            "SELECT j.id FROM ai_review_job j "
            "WHERE j.status = 'succeeded' AND j.review_id IS NOT NULL "
            "AND NOT EXISTS (SELECT 1 FROM ai_review r WHERE r.id = j.review_id)")).scalars().all()


class DastAutoTriageTestCase(_DbCase):

    def _import_batch(self, finding_id):
        from services.ai_review_service import _perform_batch_review
        with patch("services.ai_review_service.requests.post") as post, \
                patch.object(self.app.config["GITLAB_SERVICE"], "get_file_content") as fetch:
            _perform_batch_review(self.app, [{"id": finding_id}], "Prod A")
            post.assert_not_called()
            fetch.assert_not_called()

    def test_a_dast_finding_keeps_its_review_row_and_the_job_says_why(self):
        test = _hierarchy(self.db)
        f = _dast_finding(self.db, test.id)
        self.db.session.commit()

        self._import_batch(f.id)

        rows, jobs = self._rows_and_jobs(f.id)
        self.assertEqual(len(jobs), 1)
        job = jobs[0]
        self.assertEqual(len(rows), 1, "the review row the job was created for must still exist")
        row = rows[0]
        self.assertEqual(job.review_id, row.id)

        from models.dashboard import AIReviewJob
        from services.ai_review_service import NOT_APPLICABLE_REASON, VERDICT_NOT_APPLICABLE
        self.assertEqual(row.verdict, VERDICT_NOT_APPLICABLE)
        self.assertEqual(row.reasoning, NOT_APPLICABLE_REASON)
        self.assertEqual(job.status, AIReviewJob.STATUS_MANUAL_REVIEW)
        self.assertEqual(job.last_error, NOT_APPLICABLE_REASON)

    def test_no_succeeded_job_points_at_a_missing_review(self):
        test = _hierarchy(self.db)
        f = _dast_finding(self.db, test.id)
        self.db.session.commit()

        self._import_batch(f.id)

        self.assertEqual(self._succeeded_jobs_without_row(), [])

    def test_a_file_path_without_line_or_package_is_not_deleted_either(self):
        """The same branch took a manifest identifier with no package metadata (the older dependency shape)."""
        test = _hierarchy(self.db, tool_name="Dependency Check")
        f = _dast_finding(self.db, test.id)
        f.file_path = "requirements.txt:pyjwt/2.9.0"
        f.dast_evidence = None
        self.db.session.commit()

        self._import_batch(f.id)

        rows, jobs = self._rows_and_jobs(f.id)
        from services.ai_review_service import VERDICT_NOT_APPLICABLE
        self.assertEqual([r.verdict for r in rows], [VERDICT_NOT_APPLICABLE])
        self.assertEqual(self._succeeded_jobs_without_row(), [])


class JobAndRowCommitTogetherTestCase(_DbCase):

    def _queued_job(self, finding):
        from models.dashboard import AIReview
        from services import ai_review_jobs
        from services.ai_review_service import AI_REVIEW_PROMPT_VERSION
        row = AIReview(finding_id=finding.id, status_type="AUTO_TRIAGE", user_email="system@ai-review",
                       user_name="AI-Review-Bot", verdict="pending", reasoning="AI Review is evaluating context...",
                       reverted=False)
        self.db.session.add(row); self.db.session.flush()
        job, _created = ai_review_jobs.enqueue(
            self.db.session, finding_id=finding.id, flow="AUTO_TRIAGE", review_id=row.id,
            evidence_fingerprint=ai_review_jobs.evidence_fingerprint(
                finding, prompt_version=AI_REVIEW_PROMPT_VERSION),
            user_email="system@ai-review", user_name="AI-Review-Bot",
            prompt_version=AI_REVIEW_PROMPT_VERSION, commit=False)
        self.db.session.commit()
        return row.id, job.id

    def test_a_run_without_its_lease_changes_neither_the_job_nor_the_row(self):
        """The job is not this worker's (never claimed): the job's finish matches nothing, so the row stays too."""
        from models.dashboard import AIReview, AIReviewJob
        from services.ai_review_service import run_job
        test = _hierarchy(self.db)
        f = _dast_finding(self.db, test.id)
        self.db.session.commit()
        row_id, job_id = self._queued_job(f)

        with patch("services.ai_review_service.requests.post") as post:
            run_job(self.app, job_id, owner="a-worker-that-holds-no-lease")
            post.assert_not_called()

        self.db.session.expire_all()
        row = self.db.session.get(AIReview, row_id)
        self.assertIsNotNone(row)
        self.assertEqual(row.verdict, "pending")
        self.assertEqual(self.db.session.get(AIReviewJob, job_id).status, AIReviewJob.STATUS_QUEUED)

    def test_a_run_whose_row_disappeared_is_not_filed_as_succeeded(self):
        """Whatever removed it, a job whose own row is gone stored nothing and must not say succeeded."""
        from models.dashboard import AIReview, AIReviewJob
        from services import ai_review_jobs
        from services.ai_review_service import run_job
        test = _hierarchy(self.db, tool_name="Semgrep")
        f = _dast_finding(self.db, test.id)
        f.file_path, f.line, f.dast_evidence = "app.py", 10, None
        self.db.session.commit()
        row_id, job_id = self._queued_job(f)
        owner = ai_review_jobs.claim_job(self.db.session, job_id)
        self.assertIsNotNone(owner)

        def _drop_row_and_skip(*_args, **_kwargs):
            self.db.session.query(AIReview).filter(AIReview.id == row_id).delete(synchronize_session=False)
            self.db.session.commit()
            return "skipped"

        with patch("services.ai_review_service._review_one_batch_finding", side_effect=_drop_row_and_skip):
            run_job(self.app, job_id, owner=owner)

        self.db.session.expire_all()
        job = self.db.session.get(AIReviewJob, job_id)
        self.assertNotEqual(job.status, AIReviewJob.STATUS_SUCCEEDED)
        self.assertEqual(job.status, AIReviewJob.STATUS_MANUAL_REVIEW)
        self.assertTrue(job.last_error)
        self.assertEqual(self._succeeded_jobs_without_row(), [])


AI_CARD = ("{% import 'partials/components.html' as ui %}"
           "{{ ui.ai_block(finding, classification='dast', ai_reviews=reviews) }}")
SUMMARY = ("{% import 'partials/components.html' as ui %}"
           "{{ ui.assessment_summary(finding, 'dast', ai_reviews=reviews) }}")


class FindingPageSaysWhyTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ["DISABLE_SCHEDULER"] = "1"
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            run_migrations(cls.app)

    def render(self, source, **context):
        with self.app.test_request_context("/"):
            return self.app.jinja_env.from_string(source).render(**context)

    def _context(self):
        from services.ai_review_service import NOT_APPLICABLE_REASON, VERDICT_NOT_APPLICABLE
        finding = SimpleNamespace(id=255006, file_path="", component_name=None, line=None,
                                  dast_evidence=dict(ZAP_EVIDENCE))
        review = SimpleNamespace(id=1, verdict=VERDICT_NOT_APPLICABLE, reasoning=NOT_APPLICABLE_REASON,
                                 status_type="AUTO_TRIAGE", reverted=False, confidence=None,
                                 human_assessment=None, created_at=None)
        return finding, [review]

    def test_the_ai_card_says_why_instead_of_not_yet_reviewed(self):
        finding, reviews = self._context()
        html = self.render(AI_CARD, finding=finding, reviews=reviews)
        self.assertNotIn("Not yet reviewed", html)
        self.assertIn("data-ai-not-applicable", html)
        self.assertIn("AI review does not apply to this finding", html)

    def test_the_summary_strip_says_not_applicable(self):
        finding, reviews = self._context()
        html = self.render(SUMMARY, finding=finding, reviews=reviews)
        self.assertIn("data-ai-not-applicable", html)
        self.assertIn("AI: Not applicable", html)


if __name__ == "__main__":
    unittest.main()
