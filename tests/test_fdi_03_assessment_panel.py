"""
FDI-03: Unified Assessment Panel on Finding Detail Page.

Validates that:
1. Unified '#assessment' section is rendered on the finding page with summary,
   identity, threat, and AI blocks.
2. '#decision' and '#activity' anchor targets remain valid.
3. ACT parity: Viewer sees the panel but no action buttons; Developer sees
   apply-FP action; Admin/Maintainer sees retry action.
4. No additional SQL queries are introduced to the finding_details route.
"""
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support
from tests import sql_counter


class AssessmentPanelTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()

        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.client = cls.app.test_client()

        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)

            from models import db, User
            from models.native import (
                NativeAppUser, NativeProduct, NativeProject, NativeEngagement,
                NativeEnvironment, NativeScanTool, NativeTest, NativeProjectMember,
            )

            # Admin user
            admin = User(id="admin_fdi", name="Admin FDI", email="admin_fdi@test.com")
            admin.role = "admin"
            db.session.add(admin)
            db.session.flush()
            admin_native = NativeAppUser(email="admin_fdi@test.com", first_name="Admin", last_name="FDI", username="admin_fdi")
            db.session.add(admin_native)

            # Viewer user
            viewer = User(id="viewer_fdi", name="Viewer FDI", email="viewer_fdi@test.com")
            viewer.role = "user"
            db.session.add(viewer)
            db.session.flush()
            viewer_native = NativeAppUser(email="viewer_fdi@test.com", first_name="Viewer", last_name="FDI", username="viewer_fdi")
            db.session.add(viewer_native)

            # Developer user
            dev = User(id="dev_fdi", name="Developer FDI", email="dev_fdi@test.com")
            dev.role = "user"
            db.session.add(dev)
            db.session.flush()
            dev_native = NativeAppUser(email="dev_fdi@test.com", first_name="Developer", last_name="FDI", username="dev_fdi")
            db.session.add(dev_native)

            db.session.flush()

            # Hierarchy
            pt = NativeProduct(name="Type A")
            db.session.add(pt)
            db.session.flush()
            prod = NativeProject(name="Prod A", prod_type_id=pt.id)
            db.session.add(prod)
            db.session.flush()
            proj = NativeEngagement(name="Proj A", product_id=prod.id)
            db.session.add(proj)
            db.session.flush()
            env = NativeEnvironment(name="prod", project_id=proj.id, product_id=prod.id)
            db.session.add(env)
            db.session.flush()
            tool = NativeScanTool(name="Trivy Scan")
            db.session.add(tool)
            db.session.flush()
            test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test_obj)
            db.session.flush()

            # Grant roles: viewer gets 'viewer', developer gets 'developer'
            db.session.add(NativeProjectMember(product_id=prod.id, user_id=viewer.id, access_level="viewer"))
            db.session.add(NativeProjectMember(product_id=prod.id, user_id=dev.id, access_level="developer"))
            db.session.commit()

            cls.admin_id = admin.id
            cls.viewer_id = viewer.id
            cls.dev_id = dev.id
            cls.test_id = test_obj.id
            cls.prod_id = prod.id
            db.session.remove()

    @classmethod
    def tearDownClass(cls):
        from models import db
        with cls.app.app_context():
            db.session.remove()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user_id):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user_id)
            sess["_fresh"] = True

    def _make_finding(self, **kwargs):
        from models.native import NativeFinding
        defaults = {
            "test_id": self.test_id,
            "title": "Test finding",
            "severity": "High",
            "date": date.today(),
            "component_name": "log4j-core",
            "component_version": "2.14.1",
            "cve": "CVE-2021-44228",
            "cwe": "502",
            "cvssv3_score": 10.0,
            "active": True,
            "false_p": False,
            "duplicate": False,
            "out_of_scope": False,
            "risk_accepted": False,
        }
        defaults.update(kwargs)
        f = NativeFinding(**defaults)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    def test_assessment_panel_structure(self):
        """The finding detail page renders the unified #assessment section with
        signal strip, threat intel, and AI assessment."""
        f = self._make_finding()
        self._login(self.admin_id)

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")

        # 1. Assessment section with id="assessment"
        self.assertIn('id="assessment"', html)
        self.assertIn("Assessment", html)
        self.assertIn("data-assessment-summary", html)
        self.assertNotIn("Signal Strip", html)

        # 2. Threat Intel block
        self.assertIn("data-threat-tier=", html)
        self.assertIn("CVE-2021-44228", html)
        self.assertIn("CWE-502", html)
        self.assertIn("10.0", html)

        # 3. AI Assessment block
        self.assertIn("AI Assessment", html)

        # 4. Anchors
        self.assertIn('href="#activity"', html)
        self.assertIn('id="activity"', html)

        # 5. The bulky metadata card is gone; verification sits with status.
        self.assertNotIn("Metadata &amp; Verification", html)
        self.assertIn("Verification", html)
        self.assertNotIn("<!-- Threat Intel Card -->", html)

        # 6. Reading order: content on the left, decision support on the right.
        self.assertLess(html.index("<!-- Description Section -->"),
                        html.index("<!-- Technical Context Section -->"))
        self.assertLess(html.index("<!-- Technical Context Section -->"),
                        html.index("<!-- Mitigation Section -->"))
        self.assertLess(html.index("<!-- RIGHT COLUMN (SIDEBAR) -->"),
                        html.index('id="assessment"'))
        self.assertLess(html.index('id="assessment"'),
                        html.index("Change Status"))

    def test_viewer_sees_panel_without_actions(self):
        """Viewer has read access: sees #assessment panel, but action forms/buttons
        like apply_ai_fp or retry_ai_review are hidden."""
        from models.dashboard import AIReview
        f = self._make_finding()

        # Add failed AI review and FP recommendation
        review = AIReview(
            finding_id=f.id,
            verdict="failed",
            status_type="AUTO_TRIAGE",
            user_email="system@ai-review",
            reasoning="Timeout calling model",
        )
        self.db.session.add(review)
        self.db.session.commit()

        # Login as Viewer
        self._login(self.viewer_id)
        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")

        # Viewer sees the assessment panel
        self.assertIn('id="assessment"', html)
        self.assertIn("data-threat-tier=", html)
        self.assertIn("AI Assessment", html)

        # Viewer must NOT see the retry form or apply-fp form
        self.assertNotIn("/ai-review/retry", html)
        self.assertNotIn("apply-false-positive", html)

    def test_developer_sees_apply_fp_action(self):
        """Developer on the project gets the decision card for an AI false-positive recommendation
        (FP-DECISION-CARD-01: the card replaced the AI block's "Review & apply" button)."""
        from models.dashboard import AIReview
        f = self._make_finding()

        review = AIReview(
            finding_id=f.id,
            verdict="flagged",
            status_type="AUTO_TRIAGE",
            assessment="false_positive",
            user_email="system@ai-review",
            reasoning="Vulnerability is in test code not loaded in runtime",
        )
        self.db.session.add(review)
        self.db.session.commit()

        # Login as Developer
        self._login(self.dev_id)
        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")

        # Developer sees the decision card's form, not the old apply-fp form
        self.assertNotIn(f"/finding/{f.id}/ai-review/{review.id}/apply-false-positive", html)
        self.assertIn(f'action="/finding/{f.id}/decision"', html)
        self.assertIn('data-fpdc-check="ai"', html)
        self.assertIn('value="false_positive"', html)

    def test_admin_sees_retry_action(self):
        """Admin sees retry AI review button in the AI block when review failed."""
        from models.dashboard import AIReview
        f = self._make_finding()

        review = AIReview(
            finding_id=f.id,
            verdict="failed",
            status_type="AUTO_TRIAGE",
            user_email="system@ai-review",
            reasoning="Timeout calling model",
        )
        self.db.session.add(review)
        self.db.session.commit()

        # Login as Admin
        self._login(self.admin_id)
        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")

        # Admin sees retry form
        self.assertIn(f"/finding/{f.id}/ai-review/retry", html)

    def test_query_count_does_not_grow(self):
        """Rendering the panel performs no SQL beyond building its route context."""
        f = self._make_finding()
        self._login(self.admin_id)

        # Warm request-global branding/settings caches before either measurement.
        self.client.get(f"/finding/{f.id}")

        def measured_get(render=True):
            with sql_counter.statements(self.db.engine, kinds=("select",)) as select_statements:
                if render:
                    resp = self.client.get(f"/finding/{f.id}")
                else:
                    # Same route and fixture, stopping only at the template
                    # boundary. Any lazy-load SELECT caused by the assessment
                    # macros therefore appears in the rendered count alone.
                    with patch('routes.projects.render_template', return_value='baseline'):
                        resp = self.client.get(f"/finding/{f.id}")
                self.assertEqual(resp.status_code, 200)
            return len(select_statements)

        context_only = measured_get(render=False)
        with_panel = measured_get(render=True)
        self.assertLessEqual(with_panel, context_only)


if __name__ == "__main__":
    unittest.main()
