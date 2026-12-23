"""
/findings page 'age' sort -- absorbs the now-removed /oldest page's
functionality via a genuine server-side re-query (dojo_service.
get_all_findings(sort_by='age')), not a client-side re-sort of the
priority-first fetch. This exercises the actual route end-to-end so a
regression in the route's sort-param validation or template wiring is
caught, not just the service-layer query logic.
"""
import os
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class FindingsPageSortTestCase(unittest.TestCase):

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
        self.db.session.add(NativeAppUser(email="admin@test.com", first_name="Admin", last_name="", username="admin"))
        self.db.session.commit()

        pt = NativeProduct(name="Type A")
        self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name="Prod A", prod_type_id=pt.id)
        self.db.session.add(prod); self.db.session.flush()
        proj = NativeEngagement(name="Proj A", product_id=prod.id)
        self.db.session.add(proj); self.db.session.flush()
        # product_id as production has it (0 of 198 environments without product_id, 2026-10-17)
        env = NativeEnvironment(name="prod", project_id=proj.id, product_id=prod.id)
        self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        self.db.session.add(tool); self.db.session.flush()
        self.test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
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

    def test_oldest_route_no_longer_exists(self):
        self._login()
        resp = self.client.get("/oldest")
        self.assertEqual(resp.status_code, 404)

    def test_findings_page_defaults_to_priority_sort(self):
        self._make_finding("high priority", priority=900, date=date.today())
        self._make_finding("low priority old", priority=5, date=date(2015, 1, 1))
        self._login()

        resp = self.client.get("/findings")

        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode()
        self.assertLess(body.index("high priority"), body.index("low priority old"))

    def test_findings_page_age_sort_surfaces_old_low_priority_finding_first(self):
        self._make_finding("high priority new", priority=900, date=date.today())
        self._make_finding("low priority ancient", priority=5, date=date(2015, 1, 1))
        self._login()

        resp = self.client.get("/findings?sort=age")

        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode()
        self.assertLess(body.index("low priority ancient"), body.index("high priority new"))

    def test_findings_page_invalid_sort_falls_back_to_priority(self):
        self._make_finding("high priority", priority=900, date=date.today())
        self._make_finding("low priority old", priority=5, date=date(2015, 1, 1))
        self._login()

        resp = self.client.get("/findings?sort=bogus")

        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode()
        self.assertLess(body.index("high priority"), body.index("low priority old"))

    def test_findings_page_severity_filter_excludes_non_matching(self):
        """Regression: get_all_findings() has supported severity/product/tool/
        breached/verified/false_p/age_bucket/exploitable filters for a while,
        but findings.html never rendered any control for them -- the route
        computed the filter and then silently never told the template what
        was selected or gave it anything to filter by."""
        self._make_finding("critical one", severity="Critical")
        self._make_finding("low one", severity="Low")
        self._login()

        resp = self.client.get("/findings?severity=Critical")

        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode()
        self.assertIn("critical one", body)
        self.assertNotIn("low one", body)

    def test_findings_page_renders_severity_and_product_filter_controls(self):
        self._login()

        resp = self.client.get("/findings?severity=High&product_id=" + str(self.test_obj.environment.project.product_id))

        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode()
        self.assertIn('name="severity"', body)
        self.assertIn('name="product_id"', body)
        self.assertIn('name="tool"', body)
        self.assertIn('selected>High<', body)
        self.assertIn('aria-label="Active filters"', body)
        self.assertIn('Severity: High', body)


if __name__ == '__main__':
    unittest.main()
