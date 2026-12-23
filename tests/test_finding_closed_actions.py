"""Triage actions belong to open findings.

A finding closed by a rescan is done: offering "Request risk acceptance" on it
parks an approval nobody has to decide, and "Create issue" opens a ticket for
something already fixed. False Positive stays reachable — correcting the record
on a closed finding is a real workflow — but says out loud that it is closed.

Findings reopen by themselves when a later scan still reports them, so the
buttons come back with them.
"""

from tests import pg_support
import os
import sys
import unittest
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["FLASK_SECRET_KEY"] = "test-secret"

from app import create_app
from models import db, User
from models.native import (
    NativeProject, NativeEngagement, NativeEnvironment, NativeTest,
    NativeScanTool, NativeFinding, NativeAppUser, NativeRiskAcceptance,
)



class ClosedFindingActionsTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        self.admin = User(id="admin-closed", name="Admin", email="admin@closed.test")
        self.admin.role = "admin"
        db.session.add(self.admin)
        db.session.add(NativeAppUser(email=self.admin.email, first_name="Admin",
                                     last_name="", username=self.admin.id))

        prod = NativeProject(name="Closed Actions Project")
        db.session.add(prod); db.session.commit()
        eng = NativeEngagement(product_id=prod.id, name="eng")
        db.session.add(eng); db.session.commit()
        env = NativeEnvironment(project_id=eng.id, product_id=prod.id, name="Production")
        db.session.add(env); db.session.commit()
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool); db.session.commit()
        self.test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="Trivy Scan")
        db.session.add(self.test_obj); db.session.commit()

        # A tracker has to be configured for "Create issue" to render at all.
        from services.settings_service import SettingsService
        SettingsService().set('GITLAB_API_TOKEN', 'test-token', is_secret=True)

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _finding(self, active=True, mitigated=None):
        f = NativeFinding(
            test_id=self.test_obj.id, title="CVE-2026-34486", severity="High",
            date=date.today() - timedelta(days=10), active=active, verified=True,
            false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
            component_name="tomcat-embed-core", component_version="11.0.20",
            mitigated=mitigated,
        )
        db.session.add(f); db.session.commit()
        return f

    def test_open_finding_offers_risk_acceptance(self):
        f = self._finding()
        html = self.client.get(f"/finding/{f.id}").get_data(as_text=True)
        self.assertIn("Request risk acceptance", html)

    def test_closed_finding_hides_risk_acceptance(self):
        f = self._finding(active=False, mitigated=datetime.now())
        html = self.client.get(f"/finding/{f.id}").get_data(as_text=True)
        self.assertNotIn("Request risk acceptance", html)
        self.assertIn("risk acceptance applies to active findings only", html)

    def test_closed_finding_keeps_false_positive_with_a_warning(self):
        f = self._finding(active=False, mitigated=datetime.now())
        html = self.client.get(f"/finding/{f.id}").get_data(as_text=True)
        self.assertIn("Mark false positive", html)
        self.assertIn("This finding is already closed", html)

    def test_open_finding_offers_create_issue(self):
        f = self._finding()
        html = self.client.get(f"/finding/{f.id}").get_data(as_text=True)
        self.assertIn("Create issue", html)

    def test_closed_finding_hides_create_issue(self):
        f = self._finding(active=False, mitigated=datetime.now())
        html = self.client.get(f"/finding/{f.id}").get_data(as_text=True)
        self.assertNotIn("Create issue", html)

    def test_posting_risk_acceptance_on_a_closed_finding_creates_nothing(self):
        """The button is gone, but the route is still reachable by hand."""
        f = self._finding(active=False, mitigated=datetime.now())
        resp = self.client.post(f"/finding/{f.id}/risk-acceptance",
                                data={"justification": "we accept it"},
                                follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(db.session.query(NativeRiskAcceptance).count(), 0)

    def test_posting_create_issue_on_a_closed_finding_creates_nothing(self):
        """The button is gone, but the route is still reachable by hand."""
        from models import IssueLink
        f = self._finding(active=False, mitigated=datetime.now())
        resp = self.client.post(f"/finding/{f.id}/issue",
                                data={"tracker_type": "gitlab",
                                      "project_path": "group/project",
                                      "title": "Fix it"},
                                follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(db.session.query(IssueLink).filter_by(finding_id=f.id).count(), 0)

    def test_quick_action_risk_acceptance_on_a_closed_finding_is_refused(self):
        f = self._finding(active=False, mitigated=datetime.now())
        resp = self.client.post(f"/finding/{f.id}/status",
                                data={"type": "risk_accepted", "value": "true",
                                      "note": "we accept it"},
                                headers={"X-Requested-With": "XMLHttpRequest"})
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(resp.get_json()["success"])
        self.assertEqual(db.session.query(NativeRiskAcceptance).count(), 0)


if __name__ == "__main__":
    unittest.main()
