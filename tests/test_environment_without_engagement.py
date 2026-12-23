"""A project's data must not vanish because its environment has no engagement.

Migration 061 merged engagements into environments: an environment now hangs
off the project directly through NativeEnvironment.product_id, and every
environment created since has no engagement row at all. Several queries were
still resolving the project the old way -- NativeTest -> NativeEnvironment ->
NativeEngagement.product_id -- which matches nothing for those environments.

Live symptom that prompted this (project 116, contoso-website-backend, 332
findings): the page header said 332 mitigated and graded it A+, while "Scan
coverage" underneath said "No scans imported yet", the findings table was
empty, MTTR showed "—", and the CI policy gate saw zero findings and passed.
The header was right -- it reads through NativeEnvironment.product_id.

Each test here creates the post-061 shape -- environment with product_id set
and NO engagement -- and asserts the data is visible.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class EnvironmentWithoutEngagementTestCase(unittest.TestCase):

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

        from models import db as _db
        from models.native import (NativeProject, NativeEnvironment, NativeScanTool,
                                   NativeTest, NativeTestImport, NativeFinding)
        self.db = _db

        self.project = NativeProject(name="post-061-project")
        self.db.session.add(self.project); self.db.session.flush()

        # The post-061 shape: straight onto the project, no engagement row.
        self.env = NativeEnvironment(name="Development", product_id=self.project.id)
        self.db.session.add(self.env); self.db.session.flush()
        self.assertIsNone(self.env.project_id)

        tool = NativeScanTool(name="Trivy Scan")
        self.db.session.add(tool); self.db.session.flush()
        self.test = NativeTest(environment_id=self.env.id, scan_tool_id=tool.id,
                               scan_date=date.today())
        self.db.session.add(self.test); self.db.session.flush()
        self.db.session.add(NativeTestImport(test_id=self.test.id))

        self.db.session.add(NativeFinding(
            test_id=self.test.id, title="CVE-2026-1", severity="Critical",
            date=date.today() - timedelta(days=30), active=True, verified=True,
            false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False))
        fixed = NativeFinding(
            test_id=self.test.id, title="CVE-2026-2", severity="High",
            date=date.today() - timedelta(days=30), active=False,
            mitigated=datetime.now() - timedelta(days=20))
        self.db.session.add(fixed)
        self.db.session.commit()

        from services.findings_service import FindingsService
        self.dojo_service = FindingsService(self.db.session)
        self.app.config['FINDINGS_SERVICE'] = self.dojo_service
        self.app.config['DOJO_SERVICE'] = self.dojo_service

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_scan_coverage_sees_the_scans(self):
        """The reported symptom: 'No scans imported yet' on a scanned project."""
        from services.coverage_service import get_scan_coverage_matrix
        matrix = {row['name']: row for row in
                  get_scan_coverage_matrix(self.db.session, product_ids=[self.project.id])}
        row = matrix["post-061-project"]
        self.assertIn("Trivy Scan", row['tools'])
        self.assertTrue(row['categories']['SCA'])

    def test_coverage_gaps_do_not_claim_a_scanned_project_has_no_sca(self):
        from services.coverage_service import get_coverage_gaps_for_products
        gaps = get_coverage_gaps_for_products(self.db.session, product_ids=[self.project.id])
        missing = gaps[0]['missing_categories'] if gaps else []
        self.assertNotIn("SCA", missing)

    def test_the_project_findings_table_is_not_empty(self):
        findings, total = self.dojo_service.get_findings_for_product(
            self.project.id, return_total=True)
        self.assertEqual(total, 2)
        self.assertEqual(len(findings), 2)

    def test_scan_history_is_not_empty(self):
        self.assertEqual(len(self.dojo_service.get_test_imports(self.project.id)), 1)

    def test_per_project_mttr_is_measured(self):
        mttr = self.dojo_service.get_mttr_stats(product_id=self.project.id)
        self.assertGreater(mttr['global'], 0)

    def test_bulk_mttr_includes_the_project(self):
        bulk = self.dojo_service.get_mttr_stats_bulk([self.project.id])
        self.assertIn(self.project.id, bulk)

    def test_latest_scan_details_are_found(self):
        self.assertIsNotNone(self.dojo_service.get_latest_scan_details(self.project.id))

    # The CI policy gate is covered end to end, through the real endpoint, by
    # test_cicd_gate.py::test_gate_sees_findings_in_an_environment_with_no_engagement
    # -- asserting it here would only re-run this file's own copy of the query.


if __name__ == "__main__":
    unittest.main()
