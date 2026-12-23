"""
Product page ('/project/<id>', despite the name it's keyed by NativeProduct)
findings table always rendered 'Generic' for every finding's project/
environment label, regardless of whether the underlying data was intact.

Root cause: dojo_service.get_findings_for_product() correctly resolves each
finding's real project name (finding -> test -> environment -> project), but
routes/projects.py's project_page() rebuilds a fresh dict for the template
per finding and never copied that field over. templates/project.html's
`{{ f.project_name or 'Generic' }}` then always saw an undefined attribute
(falsy in Jinja) and fell back to the literal placeholder -- so the page
could never actually tell two projects/environments apart, independent of
whether the finding's own data was correct.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class ProjectPageFindingProjectNameTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db, User
        self.db = _db

        from models.native import (
            NativeAppUser, NativeProduct, NativeProject, NativeEngagement,
            NativeEnvironment, NativeScanTool, NativeTest, NativeFinding,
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
        self.proj = NativeEngagement(name="Tag Release", product_id=self.prod.id)
        self.db.session.add(self.proj); self.db.session.flush()
        # name matches the engagement's -- migration 061 backfills the
        # environment's name from its engagement, so a real post-merge
        # environment never disagrees with its (legacy, still-present)
        # engagement's name the way a from-scratch fixture could.
        env = NativeEnvironment(name="Tag Release", project_id=self.proj.id, product_id=self.prod.id)
        self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        self.db.session.add(tool); self.db.session.flush()
        self.test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(self.test_obj); self.db.session.flush()

        self.finding = NativeFinding(
            test_id=self.test_obj.id, title="pillow - CVE-2026-59198", severity="High",
            component_name="pillow", date=date.today(), active=True,
        )
        self.db.session.add(self.finding)
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    def test_project_page_shows_real_project_name_not_generic_placeholder(self):
        self._login()

        resp = self.client.get(f"/project/{self.prod.id}")

        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode()
        self.assertIn("Tag Release", body)


if __name__ == '__main__':
    unittest.main()
