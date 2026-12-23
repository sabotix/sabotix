"""
routes/projects.py::retry_ai_review — the manual "Retry" button added
2026-08-22 for failed AI reviews. Scoped to maintainer/owner (via
require_product_access, see tests/test_require_product_access.py for the
decorator's own coverage) or admin/sec_admin; dispatches through
trigger_ai_review() (interactive false_p/risk_accepted origin, replayed
with the ORIGINAL analyst's identity from the failed review row) or
trigger_batch_ai_review() (AUTO_TRIAGE origin, no human identity to
replay) depending on the failed review's status_type.
"""
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _make_hierarchy(db, product_name="Prod A"):
    from models.native import (
        NativeProduct, NativeProject, NativeEngagement,
        NativeEnvironment, NativeScanTool, NativeTest,
    )
    pt = NativeProduct(name=f"Type for {product_name}")
    db.session.add(pt); db.session.flush()
    prod = NativeProject(name=product_name, prod_type_id=pt.id)
    db.session.add(prod); db.session.flush()
    proj = NativeEngagement(name=f"Proj for {product_name}", product_id=prod.id)
    db.session.add(proj); db.session.flush()
    env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id)
    db.session.add(env); db.session.flush()
    tool = NativeScanTool(name="Trivy Scan")
    db.session.add(tool); db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test); db.session.flush()
    return prod, test


def _make_finding(db, test_id, title="CVE-Finding", severity="High"):
    from models.native import NativeFinding
    # These tests exercise retry authorization/dispatch, not source-type
    # classification. Make the fixture unambiguously source-backed so the OS
    # exclusion gate cannot turn an unrelated retry test into an OS test.
    f = NativeFinding(test_id=test_id, title=title, severity=severity,
                      date=date.today(), file_path="app.py", line=10)
    db.session.add(f); db.session.flush()
    return f

from tests import pg_support


class RetryAiReviewRouteTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db, User
        self.db = _db

        from models.native import NativeAppUser, NativeProjectMember

        self.admin = User(id="admin", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        self.db.session.add(self.admin)

        self.maintainer = User(id="maintainer", name="Maintainer", email="maintainer@test.com")
        self.maintainer.role = "user"
        self.db.session.add(self.maintainer)

        self.outsider = User(id="outsider", name="Outsider", email="outsider@test.com")
        self.outsider.role = "user"
        self.db.session.add(self.outsider)

        self.db.session.flush()
        for u in (self.admin, self.maintainer, self.outsider):
            self.db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username=u.id))
        self.db.session.commit()

        self.prod, self.test_obj = _make_hierarchy(self.db, "Prod A")
        self.db.session.add(NativeProjectMember(product_id=self.prod.id, user_id=self.maintainer.id, access_level="maintainer"))
        self.db.session.commit()

        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '1')
        self.app.config['SETTINGS_SERVICE'].set('OPENAI_API_KEY', 'sk-or-test')

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login_as(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True

    def _add_failed_review(self, finding_id, status_type, user_email="analyst@test.com", user_name="Original Analyst"):
        from models.dashboard import AIReview
        review = AIReview(
            finding_id=finding_id, status_type=status_type, user_email=user_email,
            user_name=user_name, verdict='failed', reasoning="boom", reverted=False,
        )
        self.db.session.add(review)
        self.db.session.commit()
        return review

    def test_outsider_denied(self):
        f = _make_finding(self.db, self.test_obj.id)
        self._add_failed_review(f.id, 'AUTO_TRIAGE')
        self._login_as(self.outsider)

        with patch('services.ai_review_service.trigger_batch_ai_review') as mock_batch:
            resp = self.client.post(f"/finding/{f.id}/ai-review/retry", follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        mock_batch.assert_not_called()

    def test_no_failed_review_rejected(self):
        f = _make_finding(self.db, self.test_obj.id)
        self._login_as(self.maintainer)

        with patch('services.ai_review_service.trigger_batch_ai_review') as mock_batch:
            resp = self.client.post(f"/finding/{f.id}/ai-review/retry", follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        # Round 2: a `needs_review` verdict is now retryable too, so the
        # message names both cases.
        self.assertIn(b"No failed or undecided AI review to retry", resp.data)
        mock_batch.assert_not_called()

    def test_auto_triage_origin_dispatches_batch_review(self):
        f = _make_finding(self.db, self.test_obj.id)
        self._add_failed_review(f.id, 'AUTO_TRIAGE')
        self._login_as(self.maintainer)

        with patch('services.ai_review_service.trigger_batch_ai_review') as mock_batch:
            resp = self.client.post(f"/finding/{f.id}/ai-review/retry", follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"AI review retry triggered", resp.data)
        mock_batch.assert_called_once()
        call_args = mock_batch.call_args.args
        self.assertEqual(call_args[1], [{'id': f.id}])
        self.assertEqual(call_args[2], "Prod A")

    def test_auto_triage_retry_flips_row_to_pending_before_redirect(self):
        """Regression: trigger_batch_ai_review()'s pipeline never
        pre-creates a placeholder row (unlike trigger_ai_review()), so the
        page the user lands back on after clicking Retry still showed the
        stale 'failed' verdict -- and the Retry button right along with it
        -- until the background dispatch finished, letting someone click
        it repeatedly and queue up redundant/concurrent calls for the same
        finding. The route must flip the row to 'pending' itself,
        synchronously, before dispatching."""
        from models.dashboard import AIReview
        f = _make_finding(self.db, self.test_obj.id)
        review = self._add_failed_review(f.id, 'AUTO_TRIAGE')
        self._login_as(self.maintainer)

        with patch('services.ai_review_service.trigger_batch_ai_review'):
            self.client.post(f"/finding/{f.id}/ai-review/retry", follow_redirects=True)

        self.db.session.refresh(review)
        self.assertEqual(review.verdict, 'pending')

    def test_interactive_origin_replays_original_analyst_identity(self):
        """The retry-clicker (maintainer) must NOT be attributed as the
        analyst -- trigger_ai_review() gets the ORIGINAL false_p/risk_accepted
        analyst's email/name straight from the failed AIReview row."""
        f = _make_finding(self.db, self.test_obj.id)
        self._add_failed_review(f.id, 'false_p', user_email="analyst@test.com", user_name="Original Analyst")
        self._login_as(self.maintainer)

        with patch('services.ai_review_service.trigger_ai_review') as mock_interactive:
            resp = self.client.post(f"/finding/{f.id}/ai-review/retry", follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        mock_interactive.assert_called_once()
        call_args = mock_interactive.call_args.args
        self.assertEqual(call_args[1], f.id)
        self.assertEqual(call_args[2], 'false_p')
        self.assertEqual(call_args[3], "analyst@test.com")
        self.assertEqual(call_args[4], "Original Analyst")

    def test_admin_can_retry_regardless_of_rbac_grant(self):
        f = _make_finding(self.db, self.test_obj.id)
        self._add_failed_review(f.id, 'AUTO_TRIAGE')
        self._login_as(self.admin)

        with patch('services.ai_review_service.trigger_batch_ai_review') as mock_batch:
            resp = self.client.post(f"/finding/{f.id}/ai-review/retry", follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        mock_batch.assert_called_once()

    def test_ai_review_disabled_globally_rejected(self):
        f = _make_finding(self.db, self.test_obj.id)
        self._add_failed_review(f.id, 'AUTO_TRIAGE')
        self.app.config['SETTINGS_SERVICE'].set('AI_REVIEW_ENABLED', '0')
        self._login_as(self.maintainer)

        with patch('services.ai_review_service.trigger_batch_ai_review') as mock_batch:
            resp = self.client.post(f"/finding/{f.id}/ai-review/retry", follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"AI Review is currently disabled", resp.data)
        mock_batch.assert_not_called()


if __name__ == '__main__':
    unittest.main()
