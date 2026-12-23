"""KEV / EPSS badges on /findings.

get_all_findings() used to omit kev_listed and epss_score entirely. The
route reads them with .get(..., False), so /findings rendered no KEV or
EPSS badge on any row -- on the page whose headline preset is
"KEV / High EPSS". triage and my_queue built their dicts straight off the
ORM object, so the badges appeared there and not here.

The values come from NativeVulnIntel rather than NativeFinding's own
columns: dojo_service's existing comment records that those columns are
"only opportunistically set at import time and can go stale", and the
exploitable_only filter already queries the live table. Reading the stale
columns would give a page whose filter and badges disagree.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class FindingsThreatIntelBadgesTestCase(unittest.TestCase):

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
        from models.native import (
            NativeAppUser, NativeProduct, NativeProject, NativeEngagement,
            NativeEnvironment, NativeScanTool, NativeTest,
        )

        self.admin = User(id="admin", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        self.db.session.add(self.admin); self.db.session.flush()
        self.db.session.add(NativeAppUser(email="admin@test.com", first_name="Admin",
                                          last_name="", username="admin"))
        self.db.session.commit()

        pt = NativeProduct(name="Type A"); self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name="Prod A", prod_type_id=pt.id)
        self.db.session.add(prod); self.db.session.flush()
        proj = NativeEngagement(name="Proj A", product_id=prod.id)
        self.db.session.add(proj); self.db.session.flush()
        # product_id as production has it (0 of 198 environments without product_id, 2026-10-17)
        env = NativeEnvironment(name="prod", project_id=proj.id, product_id=prod.id)
        self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan"); self.db.session.add(tool); self.db.session.flush()
        self.test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(self.test_obj); self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    def test_service_returns_live_threat_intel(self):
        from models.native import NativeFinding, NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve="CVE-2022-22965", kev_listed=True, epss_score=0.944))
        # The finding's own denormalised columns say the opposite; the live
        # table must win, the same way the exploitable_only filter uses it.
        self.db.session.add(NativeFinding(
            test_id=self.test_obj.id, title="Spring RCE", severity="Critical",
            active=True, date=date.today(), cve="CVE-2022-22965",
            kev_listed=False, epss_score=None,
        ))
        self.db.session.commit()

        svc = self.app.config["DOJO_SERVICE"]
        rows, _total = svc.get_all_findings(page=1, per_page=50)
        row = next(r for r in rows if r["title"] == "Spring RCE")
        self.assertTrue(row["kev_listed"], "kev_listed must come from NativeVulnIntel")
        self.assertAlmostEqual(0.944, row["epss_score"])

    def test_findings_page_renders_the_badges(self):
        from models.native import NativeFinding, NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve="CVE-2022-22965", kev_listed=True, epss_score=0.944))
        self.db.session.add(NativeFinding(
            test_id=self.test_obj.id, title="Spring RCE", severity="Critical",
            active=True, date=date.today(), cve="CVE-2022-22965",
        ))
        self.db.session.commit()
        self._login()

        html = self.client.get("/findings").get_data(as_text=True)
        self.assertIn(">KEV<", html, "the KEV badge never rendered on /findings")
        self.assertIn("EPSS 94.4%", html)

    def test_finding_without_intel_gets_no_badge(self):
        from models.native import NativeFinding
        self.db.session.add(NativeFinding(
            test_id=self.test_obj.id, title="Plain finding", severity="Low",
            active=True, date=date.today(), cve="CVE-2019-0001",
        ))
        self.db.session.commit()
        self._login()

        html = self.client.get("/findings").get_data(as_text=True)
        self.assertNotIn(">KEV<", html)


if __name__ == "__main__":
    unittest.main()
