"""
Product page ('/project/<id>') priority/risk_level source of truth.

Previously project_page() recomputed priority/risk_level live via
priority_service.compute_priority() on every page load, while every other
page (Findings, Triage Queue, My Queue) read the stored NativeFinding
column -- two independent code paths for "the same" number that could (and
did: the KEV/cutover-backfill incident) silently disagree. Every mutation
that can actually change a finding's score already triggers a recompute
(business context edits, engine create/edit/set-default, EPSS/KEV ingest --
see utils/priority_recompute.py and
vuln_intel_service.py::_recompute_findings_for_cves), so the stored column
is safe to trust everywhere now. project_page() was switched to read it
directly instead of recomputing -- this is a regression test for that: the
stored value must be what renders, not a value freshly computed at request
time (which, for a finding with no assigned severity/context to score
against, would come out different).
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class ProjectPageUsesStoredPriorityTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db, User
        self.db = _db

        from models.native import (
            NativeAppUser, NativeProduct, NativeProject, NativeEngagement,
            NativeEnvironment, NativeScanTool, NativeTest, NativeFinding,
        )

        self.admin = User(id="admin", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        self.db.session.add(self.admin)
        self.db.session.flush()
        self.db.session.add(NativeAppUser(email="admin@test.com", first_name="Admin", last_name="", username="admin"))
        self.db.session.commit()

        pt = NativeProduct(name="Type A")
        self.db.session.add(pt); self.db.session.flush()
        self.prod = NativeProject(name="Prod A", prod_type_id=pt.id)
        self.db.session.add(self.prod); self.db.session.flush()
        proj = NativeEngagement(name="Proj A", product_id=self.prod.id)
        self.db.session.add(proj); self.db.session.flush()
        env = NativeEnvironment(name="prod", project_id=proj.id, product_id=self.prod.id)
        self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        self.db.session.add(tool); self.db.session.flush()
        self.test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(self.test_obj); self.db.session.flush()

        # A stored score deliberately far from anything default weights would
        # naturally produce for a bare, no-context High-severity finding --
        # if the page were still computing live, it would show a different
        # number, not this one.
        self.finding = NativeFinding(
            test_id=self.test_obj.id, title="stale-vs-fresh probe", severity="High",
            component_name="pkg", date=date.today(), active=True,
            priority=873, risk_level='urgent',
        )
        self.db.session.add(self.finding)
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    def test_project_page_shows_stored_priority_and_risk_level(self):
        self._login()

        resp = self.client.get(f"/project/{self.prod.id}")

        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode()
        self.assertIn("873", body)
        self.assertIn("Urgent", body)


if __name__ == '__main__':
    unittest.main()
