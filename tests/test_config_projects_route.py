"""
routes/config.py: config_projects() — the layer it managed, and its removal.

This file was written when the route was a full Engagement CRUD page
(create/edit/delete `NativeEngagement` rows under a product) that had lost its
@config_bp.route decorator and had no product-scoped access check. Both were
fixed here.

`hierarchy-04` then removed the layer itself. The screen sat *under* a Project
and offered a second list called "Projects" — the legacy Engagement layer — so
a Project appeared to contain Projects. The import path stopped creating those
rows at migration 061; only this screen still did.

What survives is the contract of a deprecated path, and it is the same
security bar as before:

* GET is authorized against the Project first, then redirects to that
  Project's Environments page — the management surface that replaced it.
* POST is not registered at all. Flask answers 405 with `Allow: GET`; no body
  is replayed against another endpoint and no id crosses between the
  `n_product` and `n_project` ID spaces.
* Nothing in `n_project` is created, changed or deleted through this path any
  more — the table and its rows are untouched, only the screen is gone.

Uses per-test temp-file SQLite databases (primary + native), real app via
create_app() + run_migrations(), and Flask's test client with a real
session login -- matching the pattern in test_require_product_access.py.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class ConfigProjectsRouteTestCase(unittest.TestCase):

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
            NativeAppUser, NativeProjectMember, NativeProduct, NativeProject,
        )

        self.member = User(id="member", name="Member", email="member@test.com")
        self.member.role = "user"
        self.db.session.add(self.member)

        self.outsider = User(id="outsider", name="Outsider", email="outsider@test.com")
        self.outsider.role = "user"
        self.db.session.add(self.outsider)

        self.admin = User(id="admin", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        self.db.session.add(self.admin)

        self.sec_admin = User(id="sec_admin", name="Sec Admin", email="secadmin@test.com")
        self.sec_admin.role = "sec_admin"
        self.db.session.add(self.sec_admin)

        self.db.session.flush()
        for u in (self.member, self.outsider, self.admin, self.sec_admin):
            self.db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username=u.id))
        self.db.session.commit()

        pt = NativeProduct(name="Type A")
        self.db.session.add(pt); self.db.session.flush()
        self.prod = NativeProject(name="Prod A", prod_type_id=pt.id)
        self.db.session.add(self.prod); self.db.session.flush()
        self.db.session.add(NativeProjectMember(
            product_id=self.prod.id, user_id=self.member.id, access_level="developer"))
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login_as(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True

    def _set_member_access(self, level):
        from models.native import NativeProjectMember
        membership = self.db.session.query(NativeProjectMember).filter_by(
            product_id=self.prod.id, user_id=self.member.id).first()
        membership.access_level = level
        self.db.session.commit()

    def _make_project_hierarchy(self):
        """project -> engagement -> environment -> test -> finding."""
        from models.native import (
            NativeEngagement, NativeEnvironment, NativeScanTool, NativeTest, NativeFinding,
        )
        proj = NativeEngagement(product_id=self.prod.id, name="Cascade Me")
        self.db.session.add(proj); self.db.session.flush()
        env = NativeEnvironment(project_id=proj.id, product_id=self.prod.id, name="dev")
        self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title="CVE-Finding", severity="High", date=date.today())
        self.db.session.add(finding); self.db.session.flush()
        self.db.session.commit()
        return proj, env, test, finding

    # -- the deprecated GET -------------------------------------------------

    def test_authorized_get_lands_on_the_projects_environments_page(self):
        self._set_member_access("maintainer")
        self._login_as(self.member)
        resp = self.client.get(f"/config/products/{self.prod.id}/projects")
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(
            resp.headers["Location"].endswith(f"/config/products/{self.prod.id}/environments"),
            f"must resolve to this project's own scope, got {resp.headers['Location']}")

        followed = self.client.get(resp.headers["Location"])
        self.assertEqual(followed.status_code, 200)
        self.assertIn("Prod A", followed.get_data(as_text=True))

    def test_the_engagement_list_is_no_longer_rendered_anywhere(self):
        """The screen that showed Projects inside a Project is gone."""
        proj, _, _, _ = self._make_project_hierarchy()
        self._set_member_access("maintainer")
        self._login_as(self.member)

        body = self.client.get(f"/config/products/{self.prod.id}/projects",
                               follow_redirects=True).get_data(as_text=True)
        self.assertNotIn("Cascade Me", body,
                         "the engagement must not be listed as a manageable row")
        self.assertNotIn("Create Project", body)
        self.assertIn("Environments for Prod A", body)

    def test_get_for_an_unknown_project_does_not_land_on_someone_elses_scope(self):
        self._login_as(self.admin)
        resp = self.client.get(f"/config/products/{self.prod.id + 9999}/projects")
        self.assertEqual(resp.status_code, 302)
        self.assertNotIn("/environments", resp.headers["Location"])

    # -- the deprecated POST is refused whole -------------------------------

    def test_post_is_refused_with_405_and_allow_get(self):
        self._set_member_access("maintainer")
        self._login_as(self.member)
        resp = self.client.post(f"/config/products/{self.prod.id}/projects", data={
            "action": "create",
            "name": "New Project",
        })
        self.assertEqual(resp.status_code, 405)
        self.assertIn("GET", resp.headers.get("Allow", ""))
        self.assertNotIn("POST", resp.headers.get("Allow", ""))

    def test_a_refused_post_creates_nothing(self):
        from models.native import NativeEngagement
        self._set_member_access("maintainer")
        self._login_as(self.member)
        self.client.post(f"/config/products/{self.prod.id}/projects", data={
            "action": "create",
            "name": "Should Not Exist",
            "description": "desc",
        })
        self.assertIsNone(self.db.session.query(NativeEngagement).filter_by(
            product_id=self.prod.id, name="Should Not Exist").first())

    def test_a_refused_post_renames_nothing(self):
        from models.native import NativeEngagement, NativeEngagementNameHistory
        proj = NativeEngagement(product_id=self.prod.id, name="Old Project Name")
        self.db.session.add(proj); self.db.session.commit()

        self._set_member_access("maintainer")
        self._login_as(self.member)
        self.client.post(f"/config/products/{self.prod.id}/projects", data={
            "action": "edit",
            "id": str(proj.id),
            "name": "New Project Name",
        })

        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeEngagement, proj.id).name, "Old Project Name")
        self.assertEqual(self.db.session.query(NativeEngagementNameHistory).filter_by(
            project_id=proj.id).count(), 0)

    def test_a_refused_post_deletes_nothing_and_cascades_nothing(self):
        """The delete this path used to perform reached findings by cascade."""
        from models.native import NativeEngagement, NativeEnvironment, NativeTest, NativeFinding
        proj, env, test, finding = self._make_project_hierarchy()

        self._set_member_access("maintainer")
        self._login_as(self.member)
        resp = self.client.post(f"/config/products/{self.prod.id}/projects", data={
            "action": "delete",
            "id": str(proj.id),
        })
        self.assertEqual(resp.status_code, 405)

        self.assertIsNotNone(self.db.session.get(NativeEngagement, proj.id))
        self.assertIsNotNone(self.db.session.get(NativeEnvironment, env.id))
        self.assertIsNotNone(self.db.session.get(NativeTest, test.id))
        self.assertIsNotNone(self.db.session.get(NativeFinding, finding.id))

    def test_admin_gets_no_exemption_from_the_405(self):
        """Method refusal is not an authorization decision."""
        from models.native import NativeEngagement
        self._login_as(self.admin)
        resp = self.client.post(f"/config/products/{self.prod.id}/projects", data={
            "action": "create",
            "name": "Admin Made This",
        })
        self.assertEqual(resp.status_code, 405)
        self.assertIsNone(self.db.session.query(NativeEngagement).filter_by(
            name="Admin Made This").first())

    # -- access control on what remains -------------------------------------

    def test_plain_user_with_no_membership_denied_get(self):
        self._login_as(self.outsider)
        resp = self.client.get(f"/config/products/{self.prod.id}/projects")
        self.assertEqual(resp.status_code, 302)
        self.assertNotIn("/environments", resp.headers["Location"],
                         "a refused user must not be handed the environments page")

        followed = self.client.get(f"/config/products/{self.prod.id}/projects",
                                   follow_redirects=True)
        # The redirect target (/config/products) is itself deny-by-default for
        # users who manage no projects, so the final response is an explicit
        # denial rather than a globally visible configuration console.
        self.assertEqual(followed.status_code, 403)
        self.assertNotIn(b"Cascade Me", followed.data)

    def test_developer_level_member_denied_get(self):
        """member starts as 'developer' access -- below the 'maintainer' bar."""
        self._login_as(self.member)
        resp = self.client.get(f"/config/products/{self.prod.id}/projects")
        self.assertEqual(resp.status_code, 302)
        self.assertNotIn("/environments", resp.headers["Location"])

    def test_owner_level_member_allowed_get(self):
        self._set_member_access("owner")
        self._login_as(self.member)
        resp = self.client.get(f"/config/products/{self.prod.id}/projects")
        self.assertTrue(
            resp.headers["Location"].endswith(f"/config/products/{self.prod.id}/environments"))

    def test_admin_bypasses_membership_requirement(self):
        """admin has no NativeProjectMember row on this product at all."""
        self._login_as(self.admin)
        resp = self.client.get(f"/config/products/{self.prod.id}/projects")
        self.assertTrue(
            resp.headers["Location"].endswith(f"/config/products/{self.prod.id}/environments"))

    def test_sec_admin_bypasses_membership_requirement(self):
        """sec_admin has no NativeProjectMember row on this product at all."""
        self._login_as(self.sec_admin)
        resp = self.client.get(f"/config/products/{self.prod.id}/projects")
        self.assertTrue(
            resp.headers["Location"].endswith(f"/config/products/{self.prod.id}/environments"))


if __name__ == "__main__":
    unittest.main()
