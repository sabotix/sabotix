"""
services/migration_service.py::_migrate_055_backfill_hash_code_for_cutover_findings

Regression: sync_dd.py never set hash_code/unique_id_from_tool either, so
DedupService.find_duplicate() can never match these findings against a
future reimport of the same scan -- every reimport would create a duplicate
finding instead of healing the original in place (the mechanism the Fortify
parser fix relies on). This migration reuses DedupService's real, current
per-tool field lists so a backfilled hash actually matches what a live
reimport would compute -- with a guard against ever assigning a degenerate
hash (every field in the tuple null) to findings whose real dedup key
(unique_id_from_tool) can't be reconstructed from stored data.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class Migration055TestCase(unittest.TestCase):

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
        self._pt = None

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _make_finding(self, tool_name, **kwargs):
        from models.native import (
            NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
            NativeScanTool, NativeTest, NativeFinding,
        )
        if self._pt is None:
            self._pt = NativeProduct(name="Type"); self.db.session.add(self._pt); self.db.session.flush()
        prod = NativeProject(name="Prod", prod_type_id=self._pt.id); self.db.session.add(prod); self.db.session.flush()
        proj = NativeEngagement(name="Proj", product_id=prod.id); self.db.session.add(proj); self.db.session.flush()
        env = NativeEnvironment(name="dev", project_id=proj.id); self.db.session.add(env); self.db.session.flush()
        tool = self.db.session.query(NativeScanTool).filter_by(name=tool_name).first()
        if not tool:
            tool = NativeScanTool(name=tool_name); self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        kwargs.setdefault("title", "x")
        kwargs.setdefault("severity", "High")
        kwargs.setdefault("date", date.today())
        f = NativeFinding(test_id=test.id, **kwargs)
        self.db.session.add(f); self.db.session.commit()
        return f

    def test_backfills_hash_for_dependency_check_finding(self):
        from services.migration_service import _migrate_055_backfill_hash_code_for_cutover_findings
        f = self._make_finding(
            "Dependency Check Scan",
            component_name="pillow", component_version="12.2.0", cve="CVE-2026-59198",
        )

        _migrate_055_backfill_hash_code_for_cutover_findings(self.app)

        self.db.session.refresh(f)
        self.assertIsNotNone(f.hash_code)

        from services.dedup_service import DedupService
        import hashlib
        expected = hashlib.sha256("pillow|12.2.0|cve-2026-59198".encode()).hexdigest()
        self.assertEqual(f.hash_code, expected)

    def test_matches_a_live_reimport_hash_for_the_same_finding(self):
        """The whole point of the backfill: a real reimport of the same finding
        data must MATCH the row it wrote, or dedup still won't work.

        Lifecycle-08 versioned the identity computation, so "match" is no longer
        "the two strings are equal": the backfill writes a generation-1 hash
        (which is what it must do — it is stamping rows that predate the change)
        and a current import recognises it through the legacy path. Asserting
        raw equality would now be asserting that the identity rules never
        change, which is the opposite of what the versioning is for."""
        from services.migration_service import _migrate_055_backfill_hash_code_for_cutover_findings
        from services.dedup_service import DedupService
        from services.parsers.base import ParsedFinding

        f = self._make_finding(
            "Dependency Check Scan",
            component_name="pillow", component_version="12.2.0", cve="CVE-2026-59198",
        )

        _migrate_055_backfill_hash_code_for_cutover_findings(self.app)
        self.db.session.refresh(f)

        pf = ParsedFinding(
            title="pillow - CVE-2026-59198", severity="High", description="",
            component_name="pillow", component_version="12.2.0", cve="CVE-2026-59198",
        )
        dedup = DedupService(self.db.session)
        legacy_hash = dedup.compute_legacy_hash(pf, "Dependency Check Scan")
        self.assertEqual(f.hash_code, legacy_hash,
                         "the backfill writes the generation it is stamping")

        # And the real guarantee: an import running the current rules finds it.
        live_hash = dedup.compute_hash(pf, "Dependency Check Scan")
        self.assertNotEqual(live_hash, legacy_hash,
                            "the computation did change; that is why the version exists")
        # The cached path is what a real import uses; the scope arguments are
        # unused there, so the finding's own project/environment stand in.
        scan_tool_id = f.test.scan_tool_id
        match, match_type = dedup.find_duplicate(
            pf, live_hash, f.test.environment.product, f.test.environment_id,
            dedup_cache=({}, {(scan_tool_id, f.hash_code): f}),
            scan_tool_id=scan_tool_id,
            legacy_hash_code=legacy_hash,
        )
        self.assertIs(match, f)
        self.assertEqual(match_type, 'legacy_hash')

    def test_skips_finding_whose_entire_dedup_key_is_null(self):
        """Trivy/Snyk/Fortify's dedup key is unique_id_from_tool alone --
        which the cutover never set and can't be reconstructed. Assigning a
        hash of an all-null tuple here would collide every such finding for
        that tool onto one identical, meaningless hash_code."""
        from services.migration_service import _migrate_055_backfill_hash_code_for_cutover_findings
        f = self._make_finding("Trivy Scan", unique_id_from_tool=None)

        _migrate_055_backfill_hash_code_for_cutover_findings(self.app)

        self.db.session.refresh(f)
        self.assertIsNone(f.hash_code)

    def test_does_not_overwrite_existing_hash_code(self):
        from services.migration_service import _migrate_055_backfill_hash_code_for_cutover_findings
        f = self._make_finding(
            "Dependency Check Scan",
            component_name="pillow", component_version="12.2.0", cve="CVE-2026-59198",
            hash_code="preexisting",
        )

        _migrate_055_backfill_hash_code_for_cutover_findings(self.app)

        self.db.session.refresh(f)
        self.assertEqual(f.hash_code, "preexisting")

    def test_falls_back_to_default_fields_for_unmapped_scan_tool(self):
        from services.migration_service import _migrate_055_backfill_hash_code_for_cutover_findings
        f = self._make_finding("Some Custom Tool", title="Custom finding", cwe="79", severity="Medium")

        _migrate_055_backfill_hash_code_for_cutover_findings(self.app)

        self.db.session.refresh(f)
        self.assertIsNotNone(f.hash_code)


if __name__ == "__main__":
    unittest.main()
