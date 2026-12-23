"""
services/migration_service.py::_migrate_054_backfill_cve_from_title_for_cutover_findings

Regression: The initial native cutover
never populated cve on any of the ~74k findings it migrated, even
though the CVE ID is usually present as plain text in the finding's own
title. Without cve, _resolve_epss_kev() can never join NativeVulnIntel, so
EPSS/KEV silently never scored these findings even though no rescan is
actually needed to recover the CVE ID itself.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class Migration054TestCase(unittest.TestCase):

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

    def _make_finding(self, title, cve=None):
        from models.native import (
            NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
            NativeScanTool, NativeTest, NativeFinding,
        )
        pt = NativeProduct(name="Type"); self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name="Prod", prod_type_id=pt.id); self.db.session.add(prod); self.db.session.flush()
        proj = NativeEngagement(name="Proj", product_id=prod.id); self.db.session.add(proj); self.db.session.flush()
        env = NativeEnvironment(name="dev", project_id=proj.id); self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan"); self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        f = NativeFinding(test_id=test.id, title=title, severity="High", date=date.today(), cve=cve)
        self.db.session.add(f); self.db.session.commit()
        return f

    def test_extracts_cve_prefixed_title(self):
        from services.migration_service import _migrate_054_backfill_cve_from_title_for_cutover_findings
        f = self._make_finding("CVE-2024-23953 org.apache.hive:hive-llap-common 3.")

        _migrate_054_backfill_cve_from_title_for_cutover_findings(self.app)

        self.db.session.refresh(f)
        self.assertEqual(f.cve, "CVE-2024-23953")

    def test_extracts_cve_suffixed_title(self):
        from services.migration_service import _migrate_054_backfill_cve_from_title_for_cutover_findings
        f = self._make_finding("org.springframework.boot:spring-boot-web-server:4.0.3 | CVE-2026-40971")

        _migrate_054_backfill_cve_from_title_for_cutover_findings(self.app)

        self.db.session.refresh(f)
        self.assertEqual(f.cve, "CVE-2026-40971")

    def test_normalizes_lowercase_cve_to_uppercase(self):
        from services.migration_service import _migrate_054_backfill_cve_from_title_for_cutover_findings
        f = self._make_finding("cve-2025-1111 some-package 1.0")

        _migrate_054_backfill_cve_from_title_for_cutover_findings(self.app)

        self.db.session.refresh(f)
        self.assertEqual(f.cve, "CVE-2025-1111")

    def test_leaves_non_cve_finding_untouched(self):
        """Fortify-style SAST findings have no CVE at all -- must stay NULL,
        not get some garbage value invented from the title."""
        from services.migration_service import _migrate_054_backfill_cve_from_title_for_cutover_findings
        f = self._make_finding("Access Control - EnvironmentCommonService.java: 45 (CFB2EE16-A44C-4DB9-8EBF-AEE0063F42B2)")

        _migrate_054_backfill_cve_from_title_for_cutover_findings(self.app)

        self.db.session.refresh(f)
        self.assertIsNone(f.cve)

    def test_does_not_overwrite_existing_cve(self):
        from services.migration_service import _migrate_054_backfill_cve_from_title_for_cutover_findings
        f = self._make_finding("CVE-2020-0001 some-package 1.0", cve="CVE-2020-9999")

        _migrate_054_backfill_cve_from_title_for_cutover_findings(self.app)

        self.db.session.refresh(f)
        self.assertEqual(f.cve, "CVE-2020-9999")


if __name__ == "__main__":
    unittest.main()
