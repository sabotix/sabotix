"""
Finding detail page — OWASP Standards expanded card must prefer the 2025
edition over 2021 for a category present in both.

Regression: the expanded card loop kept `('2025' in ot or loop.first)` --
if a 2021 tag happened to be first in `finding.tags` (as GitHub tags land in
whatever order the scanner/parser wrote them), it claimed the category code
via `shown_cats` and permanently locked out the later 2025 entry for that
same code, even though the badge row above correctly showed both years.
CWE-134 (finding #230168 in production) hit exactly this: Semgrep's SARIF
rule metadata carried OWASP-A01:2021 before OWASP-A01:2025.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class FindingOwaspStandardCardTestCase(unittest.TestCase):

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
        tool = NativeScanTool(name="Semgrep")
        self.db.session.add(tool); self.db.session.flush()
        self.test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(self.test_obj); self.db.session.flush()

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

    @staticmethod
    def _owasp_section(html):
        """Just the OWASP Standards block. The page also renders a raw tag
        chip for every value in finding.tags, so a page-wide substring check
        cannot tell "badge shown" from "raw tag listed"."""
        start = html.index("OWASP Standards")
        end = html.find("</section>", start)
        return html[start:end if end != -1 else len(html)]

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    def _make_sast_finding(self, tags, cwe="134"):
        from models.native import NativeFinding
        from models.dashboard import FindingClassification
        f = NativeFinding(
            test_id=self.test_obj.id, title="Format string finding", severity="Medium",
            cwe=cwe, file_path="src/app/api/route.ts", line=89,
            date=date.today(), tags=tags,
        )
        self.db.session.add(f)
        self.db.session.flush()
        self.db.session.add(FindingClassification(finding_id=f.id, source_type='sast'))
        self.db.session.commit()
        return f

    def test_2025_card_shown_even_when_2021_tag_arrives_first(self):
        f = self._make_sast_finding(tags=["OWASP-A01:2021", "OWASP-A01:2025"])
        self._login()

        resp = self.client.get(f"/finding/{f.id}")
        section = self._owasp_section(resp.data.decode())

        self.assertEqual(resp.status_code, 200)
        # OWASP-07: the 2025 code is the badge; the 2021 code is a note on the card.
        self.assertIn("A01:2025", section)
        self.assertIn("2021: A01", section)
        # But the expanded card (with description/links) must be the 2025 one.
        self.assertIn("2025 Standard", section)
        self.assertNotIn("2021 Standard", section)

    def test_2025_card_shown_when_2025_tag_already_first(self):
        f = self._make_sast_finding(tags=["OWASP-A01:2025", "OWASP-A01:2021"])
        self._login()

        resp = self.client.get(f"/finding/{f.id}")
        section = self._owasp_section(resp.data.decode())

        self.assertEqual(resp.status_code, 200)
        self.assertIn("2025 Standard", section)
        self.assertNotIn("2021 Standard", section)

    def test_2021_only_tag_still_renders_a_card(self):
        """A finding tagged only for 2021 must still get a card -- it is
        shown with the canonical 2025 data for that concept (OWASP-03), but
        it must not be dropped."""
        f = self._make_sast_finding(tags=["OWASP-A01:2021"])
        self._login()

        resp = self.client.get(f"/finding/{f.id}")
        section = self._owasp_section(resp.data.decode())

        self.assertEqual(resp.status_code, 200)
        self.assertIn("2021: A01", section)
        self.assertIn("A01:2025", section)
        self.assertIn("Broken Access Control", section)

    def test_unsupported_edition_tag_is_not_rendered_at_all(self):
        """2017 has no catalog, so its badge could never open a card or a
        guide page. Worse, its number means a different category: 2017's A01
        is Injection while 2025's A01 is Broken Access Control. The badge is
        dropped rather than shown as a dead end."""
        f = self._make_sast_finding(tags=["OWASP-A01:2017", "OWASP-A05:2025"])
        self._login()

        resp = self.client.get(f"/finding/{f.id}")
        section = self._owasp_section(resp.data.decode())

        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("A01:2017", section)
        self.assertIn("A05:2025", section)

    def test_only_unsupported_edition_falls_back_to_cwe_mapping(self):
        """With every OWASP tag unusable the section must not render an empty
        shell; the CWE-derived fallback takes over. CWE-89 maps to Injection,
        which is what the finding actually is -- not the Broken Access
        Control that its 2017 tag number would have implied."""
        f = self._make_sast_finding(tags=["OWASP-A01:2017"], cwe="89")
        self._login()

        resp = self.client.get(f"/finding/{f.id}")
        section = self._owasp_section(resp.data.decode())

        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("A01:2017", section)
        self.assertNotIn("Broken Access Control", section)


if __name__ == "__main__":
    unittest.main()
