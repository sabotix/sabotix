"""
Finding detail page — CVSS/EPSS/KEV data plumbing and the KEV 'urgent'
override actually taking effect on a live page render.

Regression #1: DojoService.get_finding_by_id() never included cve/cwe/
cvssv3_score/epss_score/kev_listed in its returned dict at all, even though
NativeFinding has all five columns -- the finding page's CVE/CWE/CVSS/EPSS/
KEV display all silently rendered nothing.

Regression #2: compute_risk_level() gained a kev_listed override (forces
'urgent' unconditionally), but only 2 of its 4 real call sites in
routes/projects.py were ever updated to pass it -- so the override worked in
background/batch recompute paths but not on live page renders. This file
exercises the actual route end-to-end, not just the scoring function, to
catch that class of gap.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class FindingKevCvssEpssDisplayTestCase(unittest.TestCase):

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
            NativeEnvironment, NativeScanTool, NativeTest, NativePrioritizationEngine,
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

        # run_migrations() seeds a legacy is_default=True engine — unset it
        # so this test's engine deterministically wins the fallback.
        self.db.session.query(NativePrioritizationEngine).update({NativePrioritizationEngine.is_default: False})
        self.engine = NativePrioritizationEngine(name="Test Engine", is_default=True, weights={
            'severity': 25, 'exploitability': 20, 'criticality': 12, 'data_classification': 10,
            'compliance': 8, 'environment': 2, 'has_auth': 5, 'external_audience': 3, 'internet_accessible': 15,
        })
        self.db.session.add(self.engine)
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    def _make_finding(self, severity="Low", **kwargs):
        from models.native import NativeFinding
        f = NativeFinding(test_id=self.test_obj.id, title="Test finding", severity=severity,
                           date=date.today(), **kwargs)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    def test_cve_cwe_cvss_render_on_finding_page(self):
        f = self._make_finding(cve="CVE-2025-1111", cwe="79", cvssv3_score=8.9)
        self._login()

        resp = self.client.get(f"/finding/{f.id}")

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"CVE-2025-1111", resp.data)
        self.assertIn(b"CWE-79", resp.data)
        self.assertIn(b"8.9", resp.data)

    def test_kev_badge_and_urgent_risk_level_render_on_finding_page(self):
        """The route-level regression: kev_listed must reach the rendered
        page as an 'Urgent' badge, not just influence a background recompute
        that never touches this request's own risk_level computation."""
        f = self._make_finding(cve="CVE-2025-2222", severity="Low", kev_listed=True)
        self._login()

        resp = self.client.get(f"/finding/{f.id}")

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Actively exploited", resp.data)
        self.assertIn(b'data-threat-tier="active"', resp.data)
        self.assertIn(b"Urgent", resp.data)

    def test_non_kev_low_severity_does_not_show_urgent(self):
        f = self._make_finding(cve="CVE-2025-3333", severity="Low", kev_listed=False)
        self._login()

        resp = self.client.get(f"/finding/{f.id}")

        self.assertEqual(resp.status_code, 200)
        self.assertNotIn(b"Actively exploited", resp.data)
        self.assertNotIn(b'data-threat-tier="active"', resp.data)

    def test_epss_from_vuln_intel_lookup_renders_even_when_findings_own_field_empty(self):
        """The finding's own epss_score/kev_listed are empty (never
        populated by import), but its CVE has vuln-intel data -- the route's
        live lookup fallback must still surface it on the page."""
        from models.native import NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve="CVE-2025-4444", epss_score=0.42, kev_listed=False))
        self.db.session.commit()

        f = self._make_finding(cve="CVE-2025-4444", severity="Medium")
        self._login()

        resp = self.client.get(f"/finding/{f.id}")

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"42.0%", resp.data)

    def test_kev_from_vuln_intel_lookup_forces_urgent_on_finding_page(self):
        """Same live-lookup fallback, but for KEV -- and confirms the
        override reaches risk_level even when kev_listed came from the
        vuln-intel table, not the finding's own field."""
        from models.native import NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve="CVE-2025-5555", kev_listed=True))
        self.db.session.commit()

        f = self._make_finding(cve="CVE-2025-5555", severity="Low")
        self._login()

        resp = self.client.get(f"/finding/{f.id}")

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Urgent", resp.data)

    def test_fdi02_stale_finding_columns_overridden_by_live_vuln_intel(self):
        """FDI-02 acceptance: Finding has stale KEV=true and EPSS 0.9 in its own columns,
        but NativeVulnIntel has KEV=false and EPSS 0.02. Page must display the live values."""
        from models.native import NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve="CVE-2025-6666", epss_score=0.02, kev_listed=False))
        self.db.session.commit()

        f = self._make_finding(cve="CVE-2025-6666", severity="Low", epss_score=0.9, kev_listed=True)
        self._login()

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        # Must show live 2.0% as the EPSS; since FDI-10 the column (90.0%) is the
        # first-found value and may appear only in that sentence, never as today's.
        self.assertIn(b"2.0%", resp.data)
        html = resp.data.decode("utf-8")
        self.assertEqual(html.count("90.0%"), html.count("EPSS was 90.0% when this finding was first found"))
        self.assertIn("EPSS was 90.0% when this finding was first found", html)
        # Not in KEV according to live intel
        self.assertIn(b"Not listed", resp.data)

    def test_fdi02_missing_vuln_intel_shows_import_time_snapshot_label(self):
        """FDI-02, as changed by FDI-10: no NativeVulnIntel row. The KEV column is
        still shown with its import-time label; the EPSS column is the value when
        first found and is never shown as today's EPSS."""
        f = self._make_finding(cve="CVE-2025-7777", severity="Low", epss_score=0.45, kev_listed=True)
        self._login()

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn(b"45.0%", resp.data)
        # FDI-09 English copy of the FDI-02 provenance label (on KEV).
        self.assertIn(b"reported at import, not refreshed", resp.data)

    def test_fdi02_header_badge_uses_intel_badges(self):
        """FDI-02 acceptance: Header status strip renders ui.intel_badges."""
        from models.native import NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve="CVE-2025-8888", epss_score=0.35, kev_listed=True))
        self.db.session.commit()

        f = self._make_finding(cve="CVE-2025-8888", severity="Low")
        self._login()

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        # intel_badges macro renders KEV and EPSS badges
        self.assertIn(b"title=\"CISA Known Exploited Vulnerabilities\">KEV<", resp.data)
        self.assertIn(b"EPSS 35.0%", resp.data)


if __name__ == "__main__":
    unittest.main()
