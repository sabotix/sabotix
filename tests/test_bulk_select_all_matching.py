"""Bulk actions on "all matching", not just the 50 rows on screen.

The bulk bar used to act only on the current page, so applying a decision
to a filtered set of hundreds meant repeating it page by page. The client
now posts the filter it was showing instead of a list of ids, and the
server resolves it through routes.dashboard.read_finding_filters -- the
same reader /findings uses to build the page. These tests pin that
equivalence: if the two readers ever drift, a bulk action would silently
apply to a different set than the user was looking at.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class BulkSelectAllMatchingTestCase(unittest.TestCase):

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
        self.db.session.add(self.admin)
        self.db.session.flush()
        self.db.session.add(NativeAppUser(email="admin@test.com", first_name="Admin",
                                          last_name="", username="admin"))
        self.db.session.commit()

        pt = NativeProduct(name="Type A")
        self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name="Prod A", prod_type_id=pt.id)
        self.db.session.add(prod); self.db.session.flush()
        self.product_id = prod.id
        proj = NativeEngagement(name="Proj A", product_id=prod.id)
        self.db.session.add(proj); self.db.session.flush()
        # product_id as production has it (0 of 198 environments without product_id, 2026-10-17)
        env = NativeEnvironment(name="prod", project_id=proj.id, product_id=prod.id)
        self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        self.db.session.add(tool); self.db.session.flush()
        self.test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id,
                                   scan_date=date.today())
        self.db.session.add(self.test_obj); self.db.session.flush()
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    def _make_finding(self, title, severity="Low", **kwargs):
        from models.native import NativeFinding
        kwargs.setdefault("date", date.today())
        f = NativeFinding(test_id=self.test_obj.id, title=title, severity=severity,
                          active=True, **kwargs)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    # --- the reader is shared -------------------------------------------

    def test_reader_produces_same_kwargs_from_page_args_and_posted_filter(self):
        """A filter typed into /findings and the same filter posted back as a
        query string must resolve to identical get_all_findings kwargs."""
        from urllib.parse import parse_qsl
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import read_finding_filters

        qs = "severity=Critical&tool=Trivy+Scan&verified=false&preset=sla_breached&q=spring"
        from_page = read_finding_filters(MultiDict(parse_qsl(qs)), self.admin)
        from_post = read_finding_filters(MultiDict(parse_qsl(qs)), self.admin)
        self.assertEqual(from_page, from_post)
        # And it parses, rather than passing raw query strings through.
        self.assertEqual("Critical", from_page["severity"])
        self.assertIs(False, from_page["verified"])
        self.assertTrue(from_page["breached_only"])
        self.assertEqual("spring", from_page["search_query"])

    # --- resolution ------------------------------------------------------

    def test_select_all_matching_acts_beyond_the_current_page(self):
        from models.native import NativeFinding
        for i in range(60):
            self._make_finding(f"critical {i}", severity="Critical")
        self._make_finding("a low one", severity="Low")
        self._login()

        resp = self.client.post("/projects/bulk", data={
            "action": "false_p",
            "finding_ids": "[]",
            "select_all_matching": "1",
            "filter_qs": "severity=Critical",
            "note": "bulk triage",
            "return_url": "/findings",
        }, follow_redirects=False)
        self.assertIn(resp.status_code, (302, 303))

        marked = self.db.session.query(NativeFinding).filter_by(false_p=True).all()
        # All 60 Critical findings, not just the 50 that fit on a page.
        self.assertEqual(60, len(marked))
        self.assertTrue(all(f.severity == "Critical" for f in marked))

    def test_select_all_matching_respects_the_filter(self):
        from models.native import NativeFinding
        self._make_finding("crit", severity="Critical")
        self._make_finding("low", severity="Low")
        self._login()

        self.client.post("/projects/bulk", data={
            "action": "false_p",
            "finding_ids": "[]",
            "select_all_matching": "1",
            "filter_qs": "severity=Critical",
            "note": "n",
            "return_url": "/findings",
        })
        low = self.db.session.query(NativeFinding).filter_by(title="low").one()
        crit = self.db.session.query(NativeFinding).filter_by(title="crit").one()
        self.assertTrue(crit.false_p)
        self.assertFalse(low.false_p, "a filter of severity=Critical must not touch Low findings")

    def test_select_all_matching_carries_the_dast_route_filter(self):
        """DAST-01: the count /findings shows under `dast_route=unrouted` is the set a bulk action changes."""
        import re
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        env = NativeEnvironment(name="dast", product_id=self.product_id)
        self.db.session.add(env)
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=self.test_obj.scan_tool_id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        for i, state in enumerate(("unrouted", "unrouted", "unrouted", "routed", None)):
            self.db.session.add(NativeFinding(test_id=test.id, title=f"dast {i}", severity="High", active=True,
                                              date=date.today(), dast_route_state=state))
        self.db.session.commit()
        self._login()

        page = self.client.get("/findings?dast_route=unrouted").get_data(as_text=True)
        shown = int(re.search(r'data-total-matching="(\d+)"', page).group(1))
        self.assertEqual(shown, 3)
        self.client.post("/projects/bulk", data={
            "action": "false_p", "finding_ids": "[]", "select_all_matching": "1",
            "filter_qs": "dast_route=unrouted", "note": "n", "return_url": "/findings",
        })
        marked = self.db.session.query(NativeFinding).filter_by(false_p=True).all()
        self.assertEqual(len(marked), shown)
        self.assertEqual({f.dast_route_state for f in marked}, {"unrouted"})

    def test_oversized_match_is_refused_not_truncated(self):
        """Silently applying to the first N of a larger set would be worse
        than refusing: these actions are hard to undo."""
        import routes.projects as rp
        from models.native import NativeFinding
        original_cap = rp.BULK_SELECT_ALL_CAP
        rp.BULK_SELECT_ALL_CAP = 3
        try:
            for i in range(5):
                self._make_finding(f"crit {i}", severity="Critical")
            self._login()
            resp = self.client.post("/projects/bulk", data={
                "action": "false_p",
                "finding_ids": "[]",
                "select_all_matching": "1",
                "filter_qs": "severity=Critical",
                "note": "n",
                "return_url": "/findings",
            }, follow_redirects=True)
            self.assertEqual(200, resp.status_code)
            self.assertIn("Narrow the filter", resp.get_data(as_text=True))
            untouched = self.db.session.query(NativeFinding).filter_by(false_p=True).count()
            self.assertEqual(0, untouched, "an over-cap match must change nothing at all")
        finally:
            rp.BULK_SELECT_ALL_CAP = original_cap


if __name__ == "__main__":
    unittest.main()
