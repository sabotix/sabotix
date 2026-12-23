"""
services/migration_service.py::_migrate_056_recompute_priority_after_cutover_cve_backfill

Migrations 054/055 backfilled cve/hash_code for cutover-orphaned findings,
but never recomputed priority/risk_level -- so a finding whose CVE turned
out to be CISA KEV-listed stayed stuck at whatever stale score it had from
before the backfill (confirmed live: product 87's netty/jquery KEV findings
were still risk_level='low' after 054/055 ran). This migration does the
retroactive recompute, same pattern as migration 049.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class Migration056TestCase(unittest.TestCase):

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

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _make_product_with_finding(self, cve=None, priority=102, risk_level='low'):
        from models.native import (
            NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
            NativeScanTool, NativeTest, NativeFinding,
        )
        suffix = str(cve or priority)
        pt = NativeProduct(name=f"Type-{suffix}"); self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name=f"Prod-{suffix}", prod_type_id=pt.id, criticality='high',
                              data_classification='confidential', compliance_scope=[],
                              has_auth=True, external_audience=True, internet_accessible=True)
        self.db.session.add(prod); self.db.session.flush()
        proj = NativeEngagement(name="Proj", product_id=prod.id); self.db.session.add(proj); self.db.session.flush()
        # The recompute reads the environment's project id (`product_id`), as every environment has had since the engagement merge.
        env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id); self.db.session.add(env); self.db.session.flush()
        tool = self.db.session.query(NativeScanTool).filter_by(name="Trivy Scan").first()
        if not tool:
            tool = NativeScanTool(name="Trivy Scan"); self.db.session.add(tool); self.db.session.flush()
        test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test_obj); self.db.session.flush()

        # Mirrors the post-054/055 state: cve is now populated (either by the
        # backfill or a real import), but priority/risk_level are still
        # whatever they were computed as beforehand -- stale until this
        # migration runs.
        f = NativeFinding(test_id=test_obj.id, title="netty finding", severity="High",
                           active=True, date=date.today(), cve=cve,
                           priority=priority, risk_level=risk_level)
        self.db.session.add(f); self.db.session.commit()
        return prod, f

    def test_recomputes_kev_finding_to_urgent(self):
        from services.migration_service import _migrate_056_recompute_priority_after_cutover_cve_backfill
        from models.native import NativeVulnIntel

        self.db.session.add(NativeVulnIntel(cve="CVE-2023-44487", epss_score=0.9, kev_listed=True))
        self.db.session.commit()

        prod, f = self._make_product_with_finding(cve="CVE-2023-44487", priority=177, risk_level='low')

        _migrate_056_recompute_priority_after_cutover_cve_backfill(self.app)

        self.db.session.refresh(f)
        self.assertEqual(f.risk_level, 'urgent')

    def test_leaves_non_kev_finding_score_consistent_with_live_compute(self):
        from services.migration_service import _migrate_056_recompute_priority_after_cutover_cve_backfill
        from services.priority_service import PriorityService, compute_priority, compute_risk_level

        prod, f = self._make_product_with_finding(cve=None, priority=999, risk_level='urgent')

        _migrate_056_recompute_priority_after_cutover_cve_backfill(self.app)

        self.db.session.refresh(f)
        engine = PriorityService(self.db.session).get_engine_for_product(prod.id)
        expected_priority = compute_priority(f, prod, engine)
        expected_risk_level = compute_risk_level(expected_priority, engine, kev_listed=False)
        self.assertEqual(f.priority, expected_priority)
        self.assertEqual(f.risk_level, expected_risk_level)

    def test_recomputes_across_multiple_products(self):
        from services.migration_service import _migrate_056_recompute_priority_after_cutover_cve_backfill
        from models.native import NativeVulnIntel

        self.db.session.add(NativeVulnIntel(cve="CVE-2020-11023", epss_score=0.1, kev_listed=True))
        self.db.session.commit()

        prod1, f1 = self._make_product_with_finding(cve="CVE-2020-11023", priority=102, risk_level='low')
        prod2, f2 = self._make_product_with_finding(cve=None, priority=50, risk_level='low')

        _migrate_056_recompute_priority_after_cutover_cve_backfill(self.app)

        self.db.session.refresh(f1)
        self.db.session.refresh(f2)
        self.assertEqual(f1.risk_level, 'urgent')
        self.assertIsNotNone(f2.priority)


if __name__ == "__main__":
    unittest.main()
