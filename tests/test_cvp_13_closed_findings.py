"""CVP-13: Show closed findings on the CVE page's 'In our environment' card.

Tests:
- CVE with 1 open and 2 closed findings (1 mitigated, 1 false positive) across two projects:
  counts, states breakdown, project list, last-closed date.
- Scoped viewer sees only their projects' closed findings (unrestricted, scoped, empty).
- Advisory page (/cve/<advisory_id>) with a closed finding, and with only a closed finding (renders, not 404).
- The open == 0 / closed > 0 sentence renders, and a CVE with neither still shows the old empty text.
- When last_closed is None, the date clause is omitted.
- /findings with cve=<CVE>&closed=closed matches findings whose CVE comes only from resolved_cve.
- SELECT query budget: load_environment issues at most 2 queries regardless of finding count.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support, sql_counter

CVE_TEST = "CVE-2026-111497"
CVE_CLOSED_ONLY = "CVE-2026-88888"
CVE_CLOSED_NODATE = "CVE-2026-77777"
CVE_EMPTY = "CVE-2026-66666"
CVE_INTEL_ONLY = "CVE-2026-44444"
CVE_RESOLVED_ONLY = "CVE-2026-55555"
# A valid GHSA id (the groups use GitHub's alphabet), or the route answers 404 before it reads anything.
GHSA_TEST = "GHSA-2323-xxxx-wwww"
GHSA_CLOSED_ONLY = "GHSA-3434-xxxx-wwww"

TODAY = datetime.now(timezone.utc).date()
MITIGATED_DATE_1 = datetime(2026, 10, 15, 14, 30)
MITIGATED_DATE_2 = datetime(2026, 10, 20, 10, 0)


class Cvp13ClosedFindingsTest(unittest.TestCase):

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
                NativeProduct, NativeProject, NativeEnvironment,
                NativeScanTool, NativeTest, NativeFinding, NativeAdvisoryIntel,
            )

            admin = User(id="admin_cvp13", name="Admin CVP13", email="admin_cvp13@test.com")
            admin.role = "admin"
            db.session.add(admin)
            cls.admin_id = admin.id

            plain = User(id="user_cvp13", name="User CVP13", email="user_cvp13@test.com")
            plain.role = "user"
            db.session.add(plain)
            cls.user_id = plain.id

            pt = NativeProduct(name="Type CVP13")
            db.session.add(pt)
            db.session.flush()

            tool = (NativeScanTool.query.filter_by(name="Trivy Scan").first()
                    or NativeScanTool(name="Trivy Scan"))
            db.session.add(tool)
            db.session.flush()

            cls.projects = {}
            for name in ("alpha", "bravo", "charlie"):
                prod = NativeProject(name=f"cvp13-{name}", prod_type_id=pt.id)
                db.session.add(prod)
                db.session.flush()
                env = NativeEnvironment(name="prod", product_id=prod.id)
                db.session.add(env)
                db.session.flush()
                test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
                db.session.add(test)
                db.session.flush()
                # ids only: the ORM instances are detached once this session is removed
                cls.projects[name] = {"id": prod.id, "test_id": test.id}

            def add_finding(project_name, cve=CVE_TEST, **kwargs):
                data = dict(
                    test_id=cls.projects[project_name]["test_id"],
                    title=f"{cve} finding in {project_name}",
                    severity="High",
                    date=TODAY - timedelta(days=5),
                    component_name="demo-pkg",
                    component_version="1.0.0",
                    cve=cve,
                    active=True,
                    false_p=False,
                    duplicate=False,
                    out_of_scope=False,
                    risk_accepted=False,
                )
                data.update(kwargs)
                f = NativeFinding(**data)
                db.session.add(f)
                db.session.flush()
                return f

            # 1. CVE_TEST:
            # - alpha: 1 open finding, 1 mitigated finding (last_closed = 2026-10-15)
            # - bravo: 1 false positive finding (mitigated is None)
            # Total: 1 open, 2 closed (1 mitigated, 1 false_p). Overall last_closed = 2026-10-15.
            add_finding("alpha", cve=CVE_TEST, active=True)
            add_finding("alpha", cve=CVE_TEST, active=False, mitigated=MITIGATED_DATE_1)
            add_finding("bravo", cve=CVE_TEST, active=True, false_p=True)

            # 2. CVE_CLOSED_ONLY (open == 0, closed > 0 with date):
            # - alpha: 1 mitigated (MITIGATED_DATE_2 = 2026-10-20)
            # - bravo: 1 mitigated (MITIGATED_DATE_1 = 2026-10-15)
            add_finding("alpha", cve=CVE_CLOSED_ONLY, active=False, mitigated=MITIGATED_DATE_2)
            add_finding("bravo", cve=CVE_CLOSED_ONLY, active=False, mitigated=MITIGATED_DATE_1)

            # 3. CVE_CLOSED_NODATE (open == 0, closed > 0 without date):
            # - alpha: 1 false positive only (mitigated is None)
            add_finding("alpha", cve=CVE_CLOSED_NODATE, active=True, false_p=True)

            # 4. GHSA_TEST: advisory page with 1 open finding and 1 closed (mitigated) finding
            add_finding("alpha", cve="", advisory_id=GHSA_TEST, active=True)
            add_finding("bravo", cve="", advisory_id=GHSA_TEST, active=False, mitigated=MITIGATED_DATE_1)
            db.session.add(NativeAdvisoryIntel(
                advisory_id=GHSA_TEST, cve=None, ecosystem="PyPI", package_name="demo-pkg",
                summary="Advisory for GHSA_TEST", source="osv",
            ))

            # 4b. GHSA_CLOSED_ONLY: no advisory row and no open finding, one closed (mitigated) finding
            add_finding("alpha", cve="", advisory_id=GHSA_CLOSED_ONLY, active=False, mitigated=MITIGATED_DATE_1)

            # 5. CVE_RESOLVED_ONLY: finding whose cve is empty and resolved_cve is set (closed)
            add_finding("charlie", cve="", resolved_cve=CVE_RESOLVED_ONLY,
                        advisory_id="GHSA-resolved-only", active=False, mitigated=MITIGATED_DATE_1)

            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config["CACHE"].clear()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin_id)
            sess["_fresh"] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _get(self, path, scope="unset"):
        if scope == "unset":
            resp = self.client.get(path)
        else:
            with patch("services.portfolio_reach_service.viewer_scope", return_value=scope):
                resp = self.client.get(path)
        return resp, resp.data.decode("utf-8")

    def test_cve_with_one_open_and_two_closed_findings(self):
        from services.cve_page_service import load_environment
        env = load_environment(self.db.session, CVE_TEST, None)

        self.assertEqual(env.open_findings, 1)
        self.assertEqual(env.projects, 1)
        self.assertEqual(env.closed_findings, 2)
        self.assertEqual(env.closed_by_state, {"false_positive": 1, "mitigated": 1})
        self.assertEqual(env.last_closed, MITIGATED_DATE_1)
        self.assertEqual(len(env.closed_projects), 2)
        self.assertEqual(env.more_closed_projects, 0)

        cp_by_id = {cp.project_id: cp for cp in env.closed_projects}
        alpha_id = self.projects["alpha"]["id"]
        bravo_id = self.projects["bravo"]["id"]

        self.assertIn(alpha_id, cp_by_id)
        self.assertEqual(cp_by_id[alpha_id].findings, 1)
        self.assertEqual(cp_by_id[alpha_id].last_closed, MITIGATED_DATE_1)

        self.assertIn(bravo_id, cp_by_id)
        self.assertEqual(cp_by_id[bravo_id].findings, 1)
        self.assertIsNone(cp_by_id[bravo_id].last_closed)

        resp, html = self._get(f"/cve/{CVE_TEST}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn('data-env-closed', html)
        self.assertIn('data-env-closed-count="2"', html)
        self.assertIn('Fixed or no longer reported', html)
        self.assertIn('False positive', html)
        self.assertIn('Show closed findings', html)
        self.assertIn(f"/findings?cve={CVE_TEST}&amp;closed=closed", html)
        self.assertIn(f"product_id={alpha_id}", html)
        self.assertIn(f"product_id={bravo_id}", html)

    def test_scoped_viewer_sees_only_their_projects_closed_findings(self):
        from services.cve_page_service import load_environment
        alpha_id = self.projects["alpha"]["id"]
        bravo_id = self.projects["bravo"]["id"]

        # Viewer who can only access alpha
        env_alpha = load_environment(self.db.session, CVE_TEST, [alpha_id])
        self.assertEqual(env_alpha.open_findings, 1)
        self.assertEqual(env_alpha.closed_findings, 1)
        self.assertEqual(env_alpha.closed_by_state, {"mitigated": 1})
        self.assertEqual(len(env_alpha.closed_projects), 1)
        self.assertEqual(env_alpha.closed_projects[0].project_id, alpha_id)
        self.assertTrue(env_alpha.scoped)

        # Viewer who can only access bravo
        env_bravo = load_environment(self.db.session, CVE_TEST, [bravo_id])
        self.assertEqual(env_bravo.open_findings, 0)
        self.assertEqual(env_bravo.closed_findings, 1)
        self.assertEqual(env_bravo.closed_by_state, {"false_positive": 1})
        self.assertEqual(len(env_bravo.closed_projects), 1)
        self.assertEqual(env_bravo.closed_projects[0].project_id, bravo_id)
        self.assertTrue(env_bravo.scoped)

        # HTML render when scoped to bravo: open == 0, closed == 1, scoped text
        _, html_bravo = self._get(f"/cve/{CVE_TEST}", scope=[bravo_id])
        self.assertIn("cvp13-bravo", html_bravo)
        self.assertNotIn("cvp13-alpha", html_bravo)
        self.assertIn("No open findings in the projects you can access. 1 closed.", html_bravo)
        self.assertIn("Counts cover only the projects you can access.", html_bravo)

        # Viewer with empty scope
        env_empty = load_environment(self.db.session, CVE_TEST, [])
        self.assertEqual(env_empty.open_findings, 0)
        self.assertEqual(env_empty.closed_findings, 0)
        self.assertEqual(len(env_empty.closed_projects), 0)

    def test_advisory_page_with_closed_finding(self):
        from services.cve_page_service import build_advisory_page
        page = build_advisory_page(self.db.session, GHSA_TEST, product_ids=None)

        self.assertEqual(page.environment.open_findings, 1)
        self.assertEqual(page.environment.closed_findings, 1)
        self.assertEqual(page.environment.closed_by_state, {"mitigated": 1})
        self.assertEqual(page.environment.last_closed, MITIGATED_DATE_1)

        resp, html = self._get(f"/cve/{GHSA_TEST}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn('data-env-closed', html)
        self.assertIn('data-env-closed-count="1"', html)
        self.assertIn('Show closed findings', html)
        self.assertIn(f"/findings?cve={GHSA_TEST}&amp;closed=closed", html)

    def test_advisory_known_only_by_a_closed_finding_renders_the_page(self):
        from services.cve_page_service import build_advisory_page
        page = build_advisory_page(self.db.session, GHSA_CLOSED_ONLY, product_ids=None)
        self.assertFalse(page.known)
        self.assertEqual(page.environment.open_findings, 0)
        self.assertEqual(page.environment.closed_findings, 1)
        self.assertFalse(page.unknown)

        resp, html = self._get(f"/cve/{GHSA_CLOSED_ONLY}")
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn('data-advisory-unknown-text', html)
        self.assertIn('data-env-closed-count="1"', html)

        # An id nothing holds, open or closed, stays the 404 empty state.
        resp, html = self._get("/cve/GHSA-4545-xxxx-wwww")
        self.assertEqual(resp.status_code, 404)
        self.assertIn('data-advisory-unknown-text', html)

    def test_open_zero_closed_positive_sentence_and_empty_text(self):
        # 1. open == 0 and closed > 0 with date:
        # "No open findings. %(num)s closed, the last on %(date)s."
        _, html_closed = self._get(f"/cve/{CVE_CLOSED_ONLY}")
        self.assertIn("No open findings. 2 closed, the last on", html_closed)
        self.assertNotIn("No open findings for this CVE.", html_closed)
        self.assertIn('data-env-closed', html_closed)
        self.assertIn('data-env-closed-count="2"', html_closed)

        # 2. open == 0 and closed > 0 without date:
        # "No open findings. %(num)s closed." (no date clause)
        _, html_nodate = self._get(f"/cve/{CVE_CLOSED_NODATE}")
        self.assertIn("No open findings. 1 closed.", html_nodate)
        self.assertNotIn("the last on", html_nodate)
        self.assertNotIn("No open findings for this CVE.", html_nodate)

        # 3. open == 0 and closed == 0:
        # Old empty text "No open findings for this CVE."
        resp, html_empty = self._get(f"/cve/{CVE_EMPTY}")
        # A CVE nobody holds is the 404 "unseen" card, not the environment card, so it has neither text.
        self.assertEqual(resp.status_code, 404)
        self.assertIn('data-cve-unseen', html_empty)
        self.assertNotIn('data-env-closed', html_empty)

        # The old empty text stays for a CVE the page knows (a live intel row) and no scan holds.
        from models.native import NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve=CVE_INTEL_ONLY, kev_listed=False, epss_score=0.01))
        self.db.session.commit()
        resp, html_known = self._get(f"/cve/{CVE_INTEL_ONLY}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("No open findings for this CVE.", html_known)
        self.assertNotIn('data-env-closed', html_known)

    def test_findings_list_cve_filter_matches_resolved_cve_when_closed(self):
        """Verify that /findings?cve=<CVE>&closed=closed returns findings whose CVE
        comes only from resolved_cve (GHSA-only rows, scanner cve blank)."""
        from services.findings_service import FindingsService
        fs = FindingsService(self.db.session)

        # Query via get_all_findings with cve=CVE_RESOLVED_ONLY and closed='closed'
        findings, total = fs.get_all_findings(
            cve=CVE_RESOLVED_ONLY,
            closed="closed",
            active_only=False,
            limit=50,
            return_total=True,
        )
        self.assertGreaterEqual(total, 1)
        matched_ids = [f["id"] for f in findings]

        # Verify the finding itself has empty cve and resolved_cve set
        from models.native import NativeFinding
        row = self.db.session.get(NativeFinding, matched_ids[0])
        self.assertTrue(not row.cve or not row.cve.strip())
        self.assertEqual(row.resolved_cve, CVE_RESOLVED_ONLY)
        self.assertFalse(row.active)

        # Also verify via HTTP request
        resp, html = self._get(f"/findings?cve={CVE_RESOLVED_ONLY}&closed=closed")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("cvp13-charlie", html)

    def test_load_environment_query_budget(self):
        """load_environment issues exactly 2 SELECT statements when querying both open and closed findings."""
        from services.cve_page_service import load_environment

        with sql_counter.statements(self.db.engine, kinds=("select", "with")) as seen:
            env = load_environment(self.db.session, CVE_TEST, None)

        self.assertEqual(len(seen), 2)
        self.assertEqual(env.open_findings, 1)
        self.assertEqual(env.closed_findings, 2)


if __name__ == "__main__":
    unittest.main()
