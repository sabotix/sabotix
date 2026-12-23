"""
templates/finding.html — AI review badge/banner accuracy.

Regression: the "RETAINED (SECADMIN OVERRIDE)" badge and "AI Override
Active... retained by a Security Admin" banner fired for ANY flagged AI
review that wasn't reverted. But AUTO_TRIAGE (proactive review of a
newly-imported finding, see services/ai_review_service.py::_perform_batch_review)
never reverts anything and never involves any human decision — so a
flagged AUTO_TRIAGE verdict always hit this same branch too, falsely
implying a SecAdmin had overridden the AI on a finding nobody had ever
triaged. Confirmed live on finding #157747: active/false_p/risk_accepted
were all still at their defaults (no human action ever taken), yet the UI
showed "RETAINED (SECADMIN OVERRIDE)".
"""
import os
import sys
import unittest
from datetime import date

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
    f = NativeFinding(test_id=test_id, title=title, severity=severity, date=date.today())
    db.session.add(f); db.session.flush()
    return f

from tests import pg_support


class FindingAiReviewBadgeTestCase(unittest.TestCase):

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

        from models.native import NativeAppUser
        self.admin = User(id="admin", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        self.db.session.add(self.admin)
        self.db.session.flush()
        self.db.session.add(NativeAppUser(email="admin@test.com", first_name="Admin", last_name="", username="admin"))

        self.bot_user = NativeAppUser(
            email="ai-review@secops.local", first_name="AI", last_name="Review-Bot", username="AI-Review-Bot"
        )
        self.db.session.add(self.bot_user)
        self.db.session.commit()

        self.prod, self.test_obj = _make_hierarchy(self.db)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    def _add_ai_note_and_review(self, finding_id, note_text, verdict, status_type, reverted):
        from models.native import NativeNote
        from models.dashboard import AIReview
        note = NativeNote(finding_id=finding_id, entry=note_text, author_id=self.bot_user.id)
        self.db.session.add(note)
        review = AIReview(
            finding_id=finding_id, status_type=status_type, user_email='system@ai-review',
            user_name='AI-Review-Bot', verdict=verdict, reasoning=note_text, reverted=reverted,
            model_used='google/gemini-3-flash-preview',
        )
        self.db.session.add(review)
        self.db.session.commit()

    def test_auto_triage_flagged_shows_potential_false_positive_not_secadmin_override(self):
        f = _make_finding(self.db, self.test_obj.id)
        self._add_ai_note_and_review(
            f.id, "\U0001f916 AI Auto-Triage: Potential False Positive identified.\n\nReasoning: test",
            verdict='flagged', status_type='AUTO_TRIAGE', reverted=False,
        )
        self._login()

        resp = self.client.get(f"/finding/{f.id}")

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"POTENTIAL FALSE POSITIVE", resp.data)
        self.assertNotIn(b"RETAINED (SECADMIN OVERRIDE)", resp.data)
        self.assertNotIn(b"an administrator or Security Admin made it", resp.data)

    def test_interactive_flagged_retained_still_shows_secadmin_override(self):
        """Regression safety: the genuine SecAdmin-override case (interactive
        review of a human's False Positive/Risk Accepted decision, retained
        despite the AI disagreeing) must keep showing its original badge —
        only AUTO_TRIAGE's unrelated case was wrong."""
        f = _make_finding(self.db, self.test_obj.id)
        self._add_ai_note_and_review(
            f.id, "AI Review — Decision Flagged (Overridden)\n\nRetained by SecAdmin.",
            verdict='flagged', status_type='false_p', reverted=False,
        )
        self._login()

        resp = self.client.get(f"/finding/{f.id}")

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"RETAINED (SECADMIN OVERRIDE)", resp.data)
        self.assertIn(b"an administrator or Security Admin made it", resp.data)

    def test_confirmed_verdict_shows_ai_assessment_badge_independent_of_verified(self):
        """The "AI: Confirmed valid" badge is sourced from the latest review's
        verdict AND status_type (see describe_ai_assessment) and must render
        regardless of finding.verified's own value — the two
        are deliberately decoupled (finding.verified is CI/human attestation,
        not AI opinion)."""
        f = _make_finding(self.db, self.test_obj.id)
        f.verified = False
        self.db.session.commit()
        self._add_ai_note_and_review(
            f.id, "Reviewed and confirmed as a valid finding.",
            verdict='confirmed', status_type='AUTO_TRIAGE', reverted=False,
        )
        self._login()

        resp = self.client.get(f"/finding/{f.id}")

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"AI: Confirmed valid", resp.data)
        self.assertIn(b"Unverified", resp.data)

    def test_the_findings_list_shows_the_newest_completed_verdict(self):
        reviewed, plain = _make_finding(self.db, self.test_obj.id), _make_finding(self.db, self.test_obj.id)
        self._add_ai_note_and_review(reviewed.id, "Looks wrong.", verdict='flagged', status_type='AUTO_TRIAGE',
                                     reverted=False)
        self._add_ai_note_and_review(reviewed.id, "Real.", verdict='confirmed', status_type='AUTO_TRIAGE',
                                     reverted=False)
        self._add_ai_note_and_review(reviewed.id, "No answer.", verdict='failed', status_type='AUTO_TRIAGE',
                                     reverted=False)
        self._login()

        page = self.client.get("/findings").get_data(as_text=True)

        self.assertIn(f'/finding/{plain.id}"', page)
        self.assertEqual(page.count('data-ai-verdict'), 2, 'one row and one card, of the reviewed finding only')
        self.assertEqual(page.count('AI: Confirmed valid'), 2)

    def test_flagged_verdict_shows_ai_assessment_badge_even_when_verified(self):
        """The contradictory case from production (finding #165253): CI
        marked the finding verified=True at import, AI later flagged it as
        a likely false positive. The AI badge must still show the AI's
        actual opinion rather than being suppressed by the Verified badge."""
        f = _make_finding(self.db, self.test_obj.id)
        f.verified = True
        self.db.session.commit()
        self._add_ai_note_and_review(
            f.id, "Potential False Positive identified.",
            verdict='flagged', status_type='AUTO_TRIAGE', reverted=False,
        )
        self._login()

        resp = self.client.get(f"/finding/{f.id}")

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"AI: Likely false positive", resp.data)
        self.assertIn(b"Verified", resp.data)

    def test_never_reviewed_eligible_finding_shows_not_yet_reviewed_with_no_button(self):
        """Regression: a finding that has never been reviewed (e.g. imported
        via proactive triage before AI review was extended to SCA findings)
        had no visible indication of that state at all — confirmed live on
        finding #165607 (jline CVE, component_name set, imported moments
        before the SCA-review fix went live). The badge shows "Not yet
        reviewed" for visibility, but deliberately has no manual trigger —
        coverage gaps like this are closed by the periodic
        run_ai_review_catchup_sweep (services/ai_review_service.py) instead
        of depending on someone noticing and clicking a button."""
        from models.native import NativeFinding
        f = NativeFinding(
            test_id=self.test_obj.id, title="jline-2.14.6.jar - CVE-2026-56741",
            severity="High", date=date.today(),
            file_path="/builds/fabrikam/backend/.m2/repository/jline/jline/2.14.6/jline-2.14.6.jar",
            component_name="jline", component_version="2.14.6",
        )
        self.db.session.add(f)
        self.db.session.commit()
        # "Not yet reviewed" is the sentence of an installation whose AI review is on and has a provider
        # (ONBOARD-01 part C: with AI review off the page says so instead).
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('AI_REVIEW_ENABLED', '1')
        settings.set('OPENROUTER_API_KEY', 'sk-test-key')
        self._login()

        resp = self.client.get(f"/finding/{f.id}")

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Not yet reviewed", resp.data)
        # Nothing to retry here -- there's no failed AIReview row at all,
        # so retry_ai_review()'s own gate (verdict must be failed/undecided) would
        # reject it anyway; the button must not render regardless of role.
        self.assertNotIn(b"ai-review/retry", resp.data)

    def test_manual_retry_control_shown_to_admin_for_failed_review(self):
        """2026-08-22 policy reversal: a failed review now offers a manual
        retry to admin/sec_admin (and RBAC maintainer/owner via
        require_product_access, exercised separately in
        test_require_product_access.py) -- the catch-up sweep remains the
        automatic safety net, but a human actively looking at a failed
        finding can now also force an immediate retry instead of waiting
        for the next sweep tick."""
        f = _make_finding(self.db, self.test_obj.id)
        self._add_ai_note_and_review(
            f.id, "The AI model call failed or returned an empty response",
            verdict='failed', status_type='AUTO_TRIAGE', reverted=False,
        )
        self._login()

        resp = self.client.get(f"/finding/{f.id}")

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"AI Review Failed", resp.data)
        self.assertIn(f"/finding/{f.id}/ai-review/retry".encode(), resp.data)

    def test_manual_retry_control_shown_for_needs_review(self):
        """An inconclusive model answer can be retried from the same place as
        an execution failure; otherwise the route accepts the retry but the UI
        gives an authorized reviewer no way to request it."""
        f = _make_finding(self.db, self.test_obj.id)
        self._add_ai_note_and_review(
            f.id, "The supplied evidence is insufficient.",
            verdict='needs_review', status_type='AUTO_TRIAGE', reverted=False,
        )
        self._login()

        resp = self.client.get(f"/finding/{f.id}")

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"AI review needs a person", resp.data)
        self.assertIn(f"/finding/{f.id}/ai-review/retry".encode(), resp.data)

    def test_no_retry_control_for_non_failed_verdicts(self):
        """Confirmed/flagged/pending reviews have nothing to retry."""
        f = _make_finding(self.db, self.test_obj.id)
        self._add_ai_note_and_review(
            f.id, "Looks fine.", verdict='confirmed', status_type='AUTO_TRIAGE', reverted=False,
        )
        self._login()

        resp = self.client.get(f"/finding/{f.id}")

        self.assertEqual(resp.status_code, 200)
        self.assertNotIn(b"ai-review/retry", resp.data)


if __name__ == '__main__':
    unittest.main()
