"""SECRETS-01 D5 (owner decision K8 a): AI review never runs on a secret scanner's finding.

Production, 2026-11-21 (internal review evidence SECRETS-01, T2, L5): 11,160 AI reviews of
Gitleaks findings; for each one the reviewer read the flagged file from the repository (`_read_source_file`), passed
it through `_redact_secrets` and sent it to the provider. The redaction left the value in about 245 distinct lines.

Now a secret scanner's finding (recognised by its scan tool's category or the parser's `secret` class tag, never by
its title) gets the existing `not_applicable` state with its own reason: no source fetch, no prompt, no provider call,
on auto-triage, on a person's decision, on a retry and on a bulk false positive.

Plan: internal plan SECRETS-01 (D5).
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


class RecognitionTestCase(unittest.TestCase):
    """`_secret_by_values`: the scanner, the parser's class tag, a person's classification; never the title."""

    def test_the_rule(self):
        from services.ai_review_service import _secret_by_values
        cases = (
            (('secret', 'Some Scanner', None, [], None), True, 'a scanner in the secret category'),
            ((None, 'Gitleaks Scan', 'Gitleaks Scan', [], None), True, 'Gitleaks with no category'),
            (('', 'Trufflehog Scan', None, None, None), True, 'Trufflehog with no category'),
            ((None, 'GitLab Secret Detection Report', None, None, None), True, 'GitLab secret detection'),
            (('sca', 'Trivy Scan', 'Trivy Scan', ['trivy', 'secret'], None), True, "Trivy's secret result"),
            (('sca', 'Trivy Scan', 'Trivy Scan', ['trivy'], None), False, "Trivy's vulnerability"),
            (('sast', 'Semgrep', 'Semgrep', ['sarif', 'sast'], None), False, 'a SAST finding'),
            (('sast', 'Fortify Scan', 'Fortify Scan', [], 'secret'), True, 'classified as secret by a person'),
            (('secret', 'Gitleaks Scan', None, [], 'sast'), True, 'a person cannot move it out of the class'),
            (('sca', 'Gitleaks Scan', None, [], None), False, 'a category, when set, is the answer'),
        )
        for args, expected, why in cases:
            with self.subTest(why):
                self.assertIs(_secret_by_values(*args), expected)

    def test_a_title_alone_does_not_make_a_secret_finding(self):
        from services.ai_review_service import is_secret_finding
        tool = SimpleNamespace(category='sast', name='Fortify Scan', parser_key='Fortify Scan')
        finding = SimpleNamespace(id=1, title='Hardcoded Secret: generic-api-key', tags=[],
                                  test=SimpleNamespace(scan_tool=tool))
        self.assertFalse(is_secret_finding(finding, classification=None))


def _hierarchy(db, *, tool_name, category, project="Prod A"):
    from models.native import (NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
                               NativeScanTool, NativeTest)
    pt = NativeProduct(name=f"Type for {project}")
    db.session.add(pt); db.session.flush()
    prod = NativeProject(name=project, prod_type_id=pt.id)
    db.session.add(prod); db.session.flush()
    eng = NativeEngagement(name=f"Proj for {project}", product_id=prod.id)
    db.session.add(eng); db.session.flush()
    env = NativeEnvironment(name="dev", project_id=eng.id, product_id=prod.id)
    db.session.add(env); db.session.flush()
    tool = db.session.query(NativeScanTool).filter_by(name=tool_name).first()
    if tool is None:
        tool = NativeScanTool(name=tool_name)
        db.session.add(tool)
    tool.category = category
    db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test); db.session.flush()
    return test


def _finding(db, test_id, *, tags=None, file_path=".env", line=3, title="Hardcoded Secret: generic-api-key"):
    from models.native import NativeFinding
    f = NativeFinding(test_id=test_id, title=title, severity="High", date=date.today(), file_path=file_path,
                      line=line, component_name=None, active=True, risk_level="high", tags=tags or [],
                      description="Masked Secret Match: ab...yz")
    db.session.add(f); db.session.flush()
    return f


class _DbCase(unittest.TestCase):

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"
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
        rows = self.db.session.query(AIReview).filter_by(finding_id=finding_id).order_by(AIReview.id).all()
        jobs = self.db.session.query(AIReviewJob).filter_by(finding_id=finding_id).all()
        return rows, jobs

    def _nothing_leaves(self):
        """No provider call and no source fetch inside the block."""
        post = patch("services.ai_review_service.requests.post")
        fetch = patch.object(self.app.config["GITLAB_SERVICE"], "get_file_content")
        return post, fetch


class AutoTriageTestCase(_DbCase):

    def _batch(self, finding_id):
        from services.ai_review_service import _perform_batch_review
        post, fetch = self._nothing_leaves()
        with post as p, fetch as g:
            _perform_batch_review(self.app, [{"id": finding_id}], "Prod A")
            p.assert_not_called()
            g.assert_not_called()

    def test_a_gitleaks_finding_gets_the_not_applicable_row_and_no_job(self):
        from services.ai_review_service import SECRET_NOT_APPLICABLE_REASON, VERDICT_NOT_APPLICABLE
        test = _hierarchy(self.db, tool_name="Gitleaks Scan", category="secret")
        f = _finding(self.db, test.id)
        self.db.session.commit()

        self._batch(f.id)

        rows, jobs = self._rows_and_jobs(f.id)
        self.assertEqual(jobs, [], "nothing to run, so no job (a Gitleaks import brings thousands)")
        self.assertEqual([(r.status_type, r.verdict, r.reasoning) for r in rows],
                         [("AUTO_TRIAGE", VERDICT_NOT_APPLICABLE, SECRET_NOT_APPLICABLE_REASON)])

    def test_a_trivy_secret_result_is_recognised_by_its_class_tag(self):
        from services.ai_review_service import SECRET_NOT_APPLICABLE_REASON, VERDICT_NOT_APPLICABLE
        test = _hierarchy(self.db, tool_name="Trivy Scan", category="sca")
        f = _finding(self.db, test.id, tags=["trivy", "secret"], file_path="app/config.py", line=10,
                     title="Secret detected: AWS Access Key ID")
        self.db.session.commit()

        self._batch(f.id)

        rows, jobs = self._rows_and_jobs(f.id)
        self.assertEqual(jobs, [])
        self.assertEqual([(r.verdict, r.reasoning) for r in rows],
                         [(VERDICT_NOT_APPLICABLE, SECRET_NOT_APPLICABLE_REASON)])

    def test_an_earlier_verdict_is_not_hidden(self):
        from models.dashboard import AIReview
        test = _hierarchy(self.db, tool_name="Gitleaks Scan", category="secret")
        f = _finding(self.db, test.id)
        self.db.session.add(AIReview(finding_id=f.id, status_type="AUTO_TRIAGE", user_email="system@ai-review",
                                     user_name="AI-Review-Bot", verdict="confirmed", reasoning="earlier",
                                     reverted=False))
        self.db.session.commit()

        self._batch(f.id)

        rows, jobs = self._rows_and_jobs(f.id)
        self.assertEqual(jobs, [])
        self.assertEqual([r.verdict for r in rows], ["confirmed"])

    def test_a_job_queued_before_the_release_ends_not_applicable_without_a_call(self):
        """A secret finding's AUTO_TRIAGE job that was already queued (or that the catch-up sweep queues) reaches
        the executor, which stops before any fetch; the row and the job carry the secret reason."""
        from models.dashboard import AIReview, AIReviewJob
        from services import ai_review_jobs
        from services.ai_review_service import (AI_REVIEW_PROMPT_VERSION, SECRET_NOT_APPLICABLE_REASON,
                                                VERDICT_NOT_APPLICABLE, run_job)
        test = _hierarchy(self.db, tool_name="Gitleaks Scan", category="secret")
        f = _finding(self.db, test.id)
        row = AIReview(finding_id=f.id, status_type="AUTO_TRIAGE", user_email="system@ai-review",
                       user_name="AI-Review-Bot", verdict="pending", reasoning="AI Review is evaluating context...",
                       reverted=False)
        self.db.session.add(row); self.db.session.flush()
        job, _ = ai_review_jobs.enqueue(
            self.db.session, finding_id=f.id, flow="AUTO_TRIAGE", review_id=row.id,
            evidence_fingerprint=ai_review_jobs.evidence_fingerprint(f, prompt_version=AI_REVIEW_PROMPT_VERSION),
            user_email="system@ai-review", user_name="AI-Review-Bot", prompt_version=AI_REVIEW_PROMPT_VERSION,
            commit=False)
        self.db.session.commit()

        post, fetch = self._nothing_leaves()
        with post as p, fetch as g:
            run_job(self.app, job.id)
            p.assert_not_called()
            g.assert_not_called()

        rows, jobs = self._rows_and_jobs(f.id)
        self.assertEqual([(r.verdict, r.reasoning) for r in rows],
                         [(VERDICT_NOT_APPLICABLE, SECRET_NOT_APPLICABLE_REASON)])
        self.assertEqual([(j.status, j.last_error) for j in jobs],
                         [(AIReviewJob.STATUS_MANUAL_REVIEW, SECRET_NOT_APPLICABLE_REASON)])


class PersonAskedTestCase(_DbCase):

    def test_no_path_that_asks_the_gate_queues_a_review(self):
        """The retry button, a false positive, a bulk false positive and a risk acceptance all ask
        `should_trigger_ai_review(finding_id)` first."""
        from services.ai_review_service import should_trigger_ai_review
        secret_test = _hierarchy(self.db, tool_name="Gitleaks Scan", category="secret")
        secret = _finding(self.db, secret_test.id)
        sast_test = _hierarchy(self.db, tool_name="Semgrep", category="sast", project="Prod B")
        sast = _finding(self.db, sast_test.id, file_path="app/views.py", line=12, title="Reflected XSS")
        self.db.session.commit()

        self.assertFalse(should_trigger_ai_review(secret.id))
        self.assertTrue(should_trigger_ai_review(sast.id), "the gate still opens for other findings")

    def test_a_false_positive_review_queued_before_the_release_is_not_sent(self):
        from models.dashboard import AIReviewJob
        from services.ai_review_service import (SECRET_NOT_APPLICABLE_REASON, VERDICT_NOT_APPLICABLE, run_job,
                                                trigger_ai_review)
        test = _hierarchy(self.db, tool_name="Gitleaks Scan", category="secret")
        f = _finding(self.db, test.id)
        self.db.session.commit()
        job_id = trigger_ai_review(self.app, f.id, "false_p", "analyst@example.test", "Analyst",
                                   user_note="placeholder value", dispatch=False)
        self.assertIsNotNone(job_id)

        post, fetch = self._nothing_leaves()
        with post as p, fetch as g:
            run_job(self.app, job_id)
            p.assert_not_called()
            g.assert_not_called()

        rows, jobs = self._rows_and_jobs(f.id)
        self.assertEqual([(r.status_type, r.verdict, r.reasoning) for r in rows],
                         [("false_p", VERDICT_NOT_APPLICABLE, SECRET_NOT_APPLICABLE_REASON)])
        self.assertEqual([j.status for j in jobs], [AIReviewJob.STATUS_MANUAL_REVIEW])


AI_CARD = ("{% import 'partials/components.html' as ui %}"
           "{{ ui.ai_block(finding, classification='secret', ai_reviews=reviews) }}")
SUMMARY = ("{% import 'partials/components.html' as ui %}"
           "{{ ui.assessment_summary(finding, 'secret', ai_reviews=reviews) }}")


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

    def _context(self, reasoning):
        from services.ai_review_service import VERDICT_NOT_APPLICABLE
        finding = SimpleNamespace(id=1, file_path=".env", component_name=None, line=3, dast_evidence=None)
        review = SimpleNamespace(id=1, verdict=VERDICT_NOT_APPLICABLE, reasoning=reasoning,
                                 status_type="AUTO_TRIAGE", reverted=False, confidence=None,
                                 human_assessment=None, created_at=None)
        return finding, [review]

    def test_the_ai_card_says_a_secret_finding_is_never_sent(self):
        from services.ai_review_service import SECRET_NOT_APPLICABLE_REASON
        finding, reviews = self._context(SECRET_NOT_APPLICABLE_REASON)
        html = self.render(AI_CARD, finding=finding, reviews=reviews)
        self.assertNotIn("Not yet reviewed", html)
        self.assertIn('data-ai-na-kind="secret"', html)
        self.assertIn("AI review is not used for secret-scanner findings", html)
        self.assertNotIn("for example a DAST result", html)

    def test_the_summary_strip_says_not_applicable_with_the_reason(self):
        from services.ai_review_service import SECRET_NOT_APPLICABLE_REASON
        finding, reviews = self._context(SECRET_NOT_APPLICABLE_REASON)
        html = self.render(SUMMARY, finding=finding, reviews=reviews)
        self.assertIn("AI: Not applicable", html)
        self.assertIn("Secret-scanner finding: nothing about it is sent to a model.", html)

    def test_a_dast_result_keeps_its_own_sentence(self):
        from services.ai_review_service import NOT_APPLICABLE_REASON
        finding, reviews = self._context(NOT_APPLICABLE_REASON)
        html = self.render(AI_CARD, finding=finding, reviews=reviews)
        self.assertIn('data-ai-na-kind="no_evidence"', html)
        self.assertIn("AI review does not apply to this finding", html)


if __name__ == "__main__":
    unittest.main()
