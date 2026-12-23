"""
Regression coverage for widening sec_admin's access to security-governance
config pages that were previously admin-only (Prioritization Engine, Vuln
Intel, Parsers, SLA writes, GitLab Discovery, AI Review settings) while
keeping true system/identity administration (mail SMTP credentials, Keycloak
auth secrets, user role grants) admin-only.

The interesting part isn't the route decorators (straightforward) — it's that
/config/settings/update and /config/settings/reveal are generic, keyed by
whatever the client sends, so a sec_admin's write access has to be enforced
per-key against SETTINGS_KEY_CATEGORY, not just at the route level, or a
crafted request could let a sec_admin touch MAIL_PASSWORD/KEYCLOAK_CLIENT_SECRET.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class SecAdminAccessTestCase(unittest.TestCase):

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

        from models import db as _db
        self.db = _db

        from models import User
        self.sec_admin = User(id="secadmin1", name="Sec Admin", email="secadmin@test.com")
        self.sec_admin.role = "sec_admin"
        self.po = User(id="po1", name="PO User", email="po@test.com")
        self.po.role = "po"
        self.plain_user = User(id="user1", name="Plain User", email="user@test.com")
        self.plain_user.role = "user"
        self.db.session.add_all([self.sec_admin, self.po, self.plain_user])
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login_as(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True

    # -----------------------------------------------------------------------
    # Route-level widening
    # -----------------------------------------------------------------------

    def test_sec_admin_can_view_prioritization_engines(self):
        self._login_as(self.sec_admin)
        resp = self.client.get("/config/prioritization-engines")
        self.assertEqual(resp.status_code, 200)

    def test_sec_admin_can_view_vuln_intel(self):
        self._login_as(self.sec_admin)
        resp = self.client.get("/config/vuln-intel")
        self.assertEqual(resp.status_code, 200)

    def test_sec_admin_can_view_ai_review_settings(self):
        self._login_as(self.sec_admin)
        resp = self.client.get("/config/settings/ai-review")
        self.assertEqual(resp.status_code, 200)

    def test_plain_user_still_blocked_from_prioritization_engines(self):
        """Regression: widening sec_admin must not accidentally widen 'user' too."""
        self._login_as(self.plain_user)
        resp = self.client.get("/config/prioritization-engines", follow_redirects=True)
        self.assertEqual(resp.status_code, 200)  # redirected to dashboard, not the config page
        self.assertNotIn(b'Prioritization Engine', resp.data)

    def test_po_still_blocked_from_prioritization_engines(self):
        """Regression: po was never granted access to this — must stay that way."""
        self._login_as(self.po)
        resp = self.client.get("/config/prioritization-engines", follow_redirects=True)
        self.assertNotIn(b'Prioritization Engine', resp.data)

    # -----------------------------------------------------------------------
    # Category-scoped settings save (the part that actually matters for safety)
    # -----------------------------------------------------------------------

    def test_sec_admin_can_save_ai_review_setting(self):
        self._login_as(self.sec_admin)
        resp = self.client.post("/config/settings/update", data={
            "active_category": "ai-review",
            "AI_REVIEW_MODEL": "anthropic/claude-sonnet-5",
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        settings_service = self.app.config.get('SETTINGS_SERVICE')
        self.assertEqual(settings_service.get('AI_REVIEW_MODEL'), 'anthropic/claude-sonnet-5')

    def test_sec_admin_can_save_custom_openai_max_tokens(self):
        self._login_as(self.sec_admin)
        resp = self.client.post("/config/settings/update", data={
            "active_category": "ai-review",
            "CUSTOM_OPENAI_MAX_TOKENS": "8192",
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            self.app.config['SETTINGS_SERVICE'].get('CUSTOM_OPENAI_MAX_TOKENS'),
            '8192',
        )

    def test_custom_openai_max_tokens_rejects_out_of_range_value(self):
        self._login_as(self.sec_admin)
        settings_service = self.app.config['SETTINGS_SERVICE']
        settings_service.set('CUSTOM_OPENAI_MAX_TOKENS', '6000')

        resp = self.client.post("/config/settings/update", data={
            "active_category": "ai-review",
            "CUSTOM_OPENAI_MAX_TOKENS": "999999",
        }, follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(settings_service.get('CUSTOM_OPENAI_MAX_TOKENS'), '6000')
        self.assertIn(b'must be between 256 and 65536', resp.data)

    def test_sec_admin_cannot_save_mail_setting_via_crafted_request(self):
        """The core enforcement: a sec_admin POSTing a MAIL_* key (even outside
        the ai-review/siem/scans/advisory categories) must be silently
        rejected server-side, not just hidden by the UI."""
        self._login_as(self.sec_admin)
        settings_service = self.app.config.get('SETTINGS_SERVICE')
        settings_service.set('MAIL_SERVER', 'original.example.com', is_secret=False)

        resp = self.client.post("/config/settings/update", data={
            "active_category": "ai-review",  # UI would never send this, but the server must not trust the client
            "MAIL_SERVER": "evil.example.com",
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        self.assertEqual(settings_service.get('MAIL_SERVER'), 'original.example.com')

    def test_admin_can_still_save_mail_setting(self):
        from models import User
        admin = User(id="admin1", name="Admin", email="admin@test.com")
        admin.role = "admin"
        self.db.session.add(admin)
        self.db.session.commit()

        self._login_as(admin)
        resp = self.client.post("/config/settings/update", data={
            "active_category": "mail",
            "MAIL_SERVER": "smtp.example.com",
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        settings_service = self.app.config.get('SETTINGS_SERVICE')
        self.assertEqual(settings_service.get('MAIL_SERVER'), 'smtp.example.com')

    def test_sec_admin_can_reveal_ai_review_secret(self):
        self._login_as(self.sec_admin)
        settings_service = self.app.config.get('SETTINGS_SERVICE')
        settings_service.set('OPENAI_API_KEY', 'sk-test-123', is_secret=True)

        resp = self.client.post("/config/settings/reveal", json={"key": "OPENAI_API_KEY"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()['value'], 'sk-test-123')

    def test_sec_admin_cannot_reveal_mail_secret(self):
        self._login_as(self.sec_admin)
        settings_service = self.app.config.get('SETTINGS_SERVICE')
        settings_service.set('MAIL_PASSWORD', 'super-secret', is_secret=True)

        resp = self.client.post("/config/settings/reveal", json={"key": "MAIL_PASSWORD"})
        self.assertEqual(resp.status_code, 403)

    def test_sec_admin_sees_editable_ai_review_fields(self):
        """Regression: the backend allows sec_admin to save ai-review settings
        (test_sec_admin_can_save_ai_review_setting), but the page used to
        render every input `readonly` for anyone who wasn't full 'admin',
        regardless of category — making the field impossible to edit from
        the UI even though the POST would have succeeded."""
        self._login_as(self.sec_admin)
        resp = self.client.get("/config/settings/ai-review")
        self.assertEqual(resp.status_code, 200)
        # The AI_REVIEW_MODEL input must not carry the readonly attribute.
        import re
        m = re.search(rb'<input[^>]*name="AI_REVIEW_MODEL"[^>]*>', resp.data)
        self.assertIsNotNone(m, "AI_REVIEW_MODEL input not found on the page")
        self.assertNotIn(b'readonly', m.group(0))

    def test_sec_admin_sees_reveal_button_for_ai_review_secret(self):
        """Regression: the reveal (eye-icon) button was gated to
        current_user.role == 'admin' only, so sec_admin had no way to
        trigger the (already-permissive) reveal_setting() backend route —
        the button just never rendered."""
        self._login_as(self.sec_admin)
        settings_service = self.app.config.get('SETTINGS_SERVICE')
        settings_service.set('OPENAI_API_KEY', 'sk-test-123', is_secret=True)

        resp = self.client.get("/config/settings/ai-review")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'data-secret-toggle="OPENAI_API_KEY"', resp.data)

    def test_sec_admin_mail_settings_still_readonly(self):
        """Regression guard: categories outside sec_admin's scope (mail) must
        stay readonly and without a reveal button for sec_admin."""
        self._login_as(self.sec_admin)
        settings_service = self.app.config.get('SETTINGS_SERVICE')
        settings_service.set('MAIL_PASSWORD', 'super-secret', is_secret=True)

        resp = self.client.get("/config/settings/mail")
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn(b'data-secret-toggle="MAIL_PASSWORD"', resp.data)
        import re
        m = re.search(rb'<input[^>]*name="MAIL_SERVER"[^>]*>', resp.data)
        if m:
            self.assertIn(b'readonly', m.group(0))

    def test_po_cannot_reach_settings_update_at_all(self):
        """po was never allowed to save settings, base-gate must still block it."""
        self._login_as(self.po)
        resp = self.client.post("/config/settings/update", data={
            "active_category": "ai-review",
            "AI_REVIEW_MODEL": "should-not-be-saved",
        }, follow_redirects=True)
        settings_service = self.app.config.get('SETTINGS_SERVICE')
        saved_val = settings_service.get('AI_REVIEW_MODEL') if settings_service else None
        self.assertNotEqual(saved_val, "should-not-be-saved",
                            "PO role must not be able to persist settings via POST /config/settings/update")

    def test_retired_product_members_route_returns_404(self):
        """Verify that the unauthenticated config_product_members route has been retired and returns 404."""
        self._login_as(self.plain_user)
        resp = self.client.post("/config/products/1/members", data={
            "action": "add",
            "user_id": self.plain_user.id,
            "access_level": "owner"
        })
        self.assertEqual(resp.status_code, 404)


    def test_product_type_detail_gets_baseline_viewer_access(self):
        """Policy: any authenticated user can view a product type page (baseline
        'viewer'), even with no explicit grant -- but write access to its
        settings still requires an explicit 'maintainer'+ grant."""
        from models.native import NativeProductType
        pt = NativeProductType(name="Baseline Viewer Test")
        self.db.session.add(pt)
        self.db.session.commit()
        pt_id = pt.id

        self._login_as(self.plain_user)
        resp_get = self.client.get(f"/product/{pt_id}", follow_redirects=True)
        self.assertEqual(resp_get.status_code, 200)
        self.assertNotIn(b"Access denied", resp_get.data)

        resp_post = self.client.post(f"/product/{pt_id}/settings", data={"name": "Hacked Name"}, follow_redirects=True)
        self.assertIn(b"Access denied: maintainer access on this product is required.", resp_post.data)

        self.db.session.refresh(pt)
        self.assertEqual(pt.name, "Baseline Viewer Test")

    def test_product_type_access_management_lifecycle(self):
        from models.native import NativeProductType, NativeProductTypeMember, NativeProductTypeTeam, NativeTeam
        with self.app.app_context():
            from models import db
            pt = NativeProductType(name="Access Mgmt Scope")
            db.session.add(pt); db.session.commit()
            pt_id = pt.id

            # Grant owner to plain_user
            mem = NativeProductTypeMember(product_type_id=pt_id, user_id=self.plain_user.id, access_level="owner")
            team = NativeTeam(name="Access Mgmt Team")
            db.session.add_all([mem, team])
            db.session.commit()
            team_id = team.id

        # Plain user (as owner) accesses management page
        self._login_as(self.plain_user)
        resp = self.client.get(f"/config/product-types/{pt_id}/access")
        self.assertEqual(resp.status_code, 200)

        # Plain user grants developer access to sec_admin user
        resp_add_u = self.client.post(f"/config/product-types/{pt_id}/access/users", data={
            "user_id": self.sec_admin.id,
            "access_level": "developer"
        }, follow_redirects=True)
        self.assertEqual(resp_add_u.status_code, 200)

        with self.app.app_context():
            from models import db
            added_u = db.session.query(NativeProductTypeMember).filter_by(product_type_id=pt_id, user_id=self.sec_admin.id).first()
            self.assertIsNotNone(added_u)
            self.assertEqual(added_u.access_level, "developer")

        # Plain user grants team access
        resp_add_t = self.client.post(f"/config/product-types/{pt_id}/access/teams", data={
            "team_id": str(team_id),
            "access_level": "maintainer"
        }, follow_redirects=True)
        self.assertEqual(resp_add_t.status_code, 200)

        with self.app.app_context():
            from models import db
            added_t = db.session.query(NativeProductTypeTeam).filter_by(product_type_id=pt_id, team_id=team_id).first()
            self.assertIsNotNone(added_t)
            self.assertEqual(added_t.access_level, "maintainer")

        # Revoke user & team access
        self.client.post(f"/config/product-types/{pt_id}/access/users/{self.sec_admin.id}/delete", follow_redirects=True)
        self.client.post(f"/config/product-types/{pt_id}/access/teams/{team_id}/delete", follow_redirects=True)

        with self.app.app_context():
            from models import db
            self.assertIsNone(db.session.query(NativeProductTypeMember).filter_by(product_type_id=pt_id, user_id=self.sec_admin.id).first())
            self.assertIsNone(db.session.query(NativeProductTypeTeam).filter_by(product_type_id=pt_id, team_id=team_id).first())

    def test_product_type_access_grants_multiple_users_in_one_submit(self):
        """The Grant User modal supports selecting several people at once
        (chips, each backed by its own hidden user_id input) -- the route
        must upsert one row per submitted user_id, all at the same level."""
        from models.native import NativeProductType, NativeProductTypeMember
        with self.app.app_context():
            from models import db
            pt = NativeProductType(name="Multi Grant Scope")
            db.session.add(pt); db.session.commit()
            pt_id = pt.id
            mem = NativeProductTypeMember(product_type_id=pt_id, user_id=self.plain_user.id, access_level="owner")
            db.session.add(mem); db.session.commit()

        from werkzeug.datastructures import MultiDict
        self._login_as(self.plain_user)
        resp = self.client.post(
            f"/config/product-types/{pt_id}/access/users",
            data=MultiDict([("user_id", self.sec_admin.id), ("user_id", self.po.id), ("access_level", "developer")]),
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)

        with self.app.app_context():
            from models import db
            for uid in (self.sec_admin.id, self.po.id):
                row = db.session.query(NativeProductTypeMember).filter_by(product_type_id=pt_id, user_id=uid).first()
                self.assertIsNotNone(row, f"expected a grant row for {uid}")
                self.assertEqual(row.access_level, "developer")


    # -----------------------------------------------------------------------
    # The Project access panel: sec_admin as on the Product panel
    # -----------------------------------------------------------------------

    def _project_panel_fixture(self):
        """A Product, a Project, a team, a developer grant for plain_user and an owner grant for po."""
        from models.native import NativeProduct, NativeProject, NativeProjectMember, NativeTeam
        portfolio = NativeProduct(id=9801, name="Panel Portfolio")
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(id=9802, name="panel-project", prod_type_id=9801)
        team = NativeTeam(id=9803, name="Panel Team")
        self.db.session.add_all([project, team])
        self.db.session.add_all([
            NativeProjectMember(product_id=9802, user_id=self.plain_user.id, access_level="developer"),
            NativeProjectMember(product_id=9802, user_id=self.po.id, access_level="owner"),
        ])
        self.db.session.commit()
        return 9802, 9803

    def test_sec_admin_can_open_the_project_access_panel(self):
        project_id, _ = self._project_panel_fixture()
        self._login_as(self.sec_admin)
        page = self.client.get(f"/config/products/{project_id}/access")
        self.assertEqual(page.status_code, 200)
        fragment = self.client.get(f"/config/products/{project_id}/access?partial=1")
        self.assertEqual(fragment.status_code, 200)

    def test_sec_admin_sees_the_project_access_modal_on_the_project_page(self):
        project_id, _ = self._project_panel_fixture()
        self._login_as(self.sec_admin)
        page = self.client.get(f"/project/{project_id}")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'id="projectAccessModal"', page.data)

    def test_sec_admin_grants_updates_and_revokes_a_user_on_a_project(self):
        from models.dashboard import AuditLog
        from models.native import NativeProjectMember
        project_id, _ = self._project_panel_fixture()
        self._login_as(self.sec_admin)

        resp = self.client.post(f"/config/products/{project_id}/access/users", data={
            "user_id": [self.sec_admin.id], "access_level": "viewer"})
        self.assertEqual(resp.status_code, 302)
        row = self.db.session.query(NativeProjectMember).filter_by(
            product_id=project_id, user_id=self.sec_admin.id).first()
        self.assertIsNotNone(row)
        self.assertEqual(row.access_level, "viewer")

        resp = self.client.post(f"/config/products/{project_id}/access/users", data={
            "user_id": [self.sec_admin.id], "access_level": "maintainer"})
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        row = self.db.session.query(NativeProjectMember).filter_by(
            product_id=project_id, user_id=self.sec_admin.id).first()
        self.assertEqual(row.access_level, "maintainer")

        resp = self.client.post(f"/config/products/{project_id}/access/users/{self.sec_admin.id}/delete")
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.query(NativeProjectMember).filter_by(
            product_id=project_id, user_id=self.sec_admin.id).first())

        audit = self.db.session.query(AuditLog).filter(
            AuditLog.action.in_(("grant_project_user", "revoke_project_user"))).order_by(AuditLog.id).all()
        self.assertEqual([a.action for a in audit],
                         ["grant_project_user", "grant_project_user", "revoke_project_user"])
        for a in audit:
            self.assertEqual((a.user_id, a.user_role, a.actor_type), (self.sec_admin.id, "sec_admin", "human"))

    def test_sec_admin_grants_updates_and_revokes_a_team_on_a_project(self):
        from models.dashboard import AuditLog
        from models.native import NativeProjectTeam
        project_id, team_id = self._project_panel_fixture()
        self._login_as(self.sec_admin)

        resp = self.client.post(f"/config/products/{project_id}/access/teams", data={
            "team_id": str(team_id), "access_level": "developer"})
        self.assertEqual(resp.status_code, 302)
        link = self.db.session.query(NativeProjectTeam).filter_by(product_id=project_id, team_id=team_id).first()
        self.assertEqual(link.access_level, "developer")

        resp = self.client.post(f"/config/products/{project_id}/access/teams", data={
            "team_id": str(team_id), "access_level": "owner"})
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        link = self.db.session.query(NativeProjectTeam).filter_by(product_id=project_id, team_id=team_id).first()
        self.assertEqual(link.access_level, "owner")

        resp = self.client.post(f"/config/products/{project_id}/access/teams/{team_id}/delete")
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.query(NativeProjectTeam).filter_by(
            product_id=project_id, team_id=team_id).first())

        audit = self.db.session.query(AuditLog).filter(
            AuditLog.action.in_(("grant_project_team", "revoke_project_team"))).order_by(AuditLog.id).all()
        self.assertEqual([a.action for a in audit],
                         ["grant_project_team", "grant_project_team", "revoke_project_team"])
        for a in audit:
            self.assertEqual((a.user_id, a.user_role), (self.sec_admin.id, "sec_admin"))

    def test_sec_admin_may_demote_or_revoke_the_last_project_owner(self):
        """The last-owner guard exempts sec_admin, as it exempts admin: an ownerless Project can be repaired."""
        from models.native import NativeProjectMember
        project_id, _ = self._project_panel_fixture()
        self._login_as(self.sec_admin)
        resp = self.client.post(f"/config/products/{project_id}/access/users", data={
            "user_id": [self.po.id], "access_level": "viewer"})
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(NativeProjectMember).filter_by(
            product_id=project_id, user_id=self.po.id).first().access_level, "viewer")

    def test_a_developer_on_the_project_still_cannot_use_the_project_panel(self):
        from models.native import NativeProjectMember, NativeProjectTeam
        project_id, team_id = self._project_panel_fixture()
        self._login_as(self.plain_user)

        self.assertEqual(self.client.get(f"/config/products/{project_id}/access?partial=1").status_code, 403)
        self.assertEqual(self.client.get(f"/config/products/{project_id}/access").status_code, 302)
        for url, data in (
            (f"/config/products/{project_id}/access/users", {"user_id": [self.plain_user.id], "access_level": "owner"}),
            (f"/config/products/{project_id}/access/teams", {"team_id": str(team_id), "access_level": "owner"}),
            (f"/config/products/{project_id}/access/users/{self.po.id}/delete", {}),
            (f"/config/products/{project_id}/access/teams/{team_id}/delete", {}),
        ):
            self.assertEqual(self.client.post(url, data=data).status_code, 302, url)

        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(NativeProjectMember).filter_by(
            product_id=project_id, user_id=self.plain_user.id).first().access_level, "developer")
        self.assertIsNotNone(self.db.session.query(NativeProjectMember).filter_by(
            product_id=project_id, user_id=self.po.id, access_level="owner").first())
        self.assertIsNone(self.db.session.query(NativeProjectTeam).filter_by(
            product_id=project_id, team_id=team_id).first())

    def test_a_project_owner_and_an_admin_still_use_the_project_panel(self):
        from models import User
        from models.native import NativeProjectMember
        project_id, _ = self._project_panel_fixture()
        admin = User(id="admin1", name="Admin", email="admin@test.com")
        admin.role = "admin"
        self.db.session.add(admin)
        self.db.session.commit()

        for actor, grantee in ((self.po, "user1"), (admin, "user1")):
            self._login_as(actor)
            self.assertEqual(self.client.get(f"/config/products/{project_id}/access").status_code, 200)
            resp = self.client.post(f"/config/products/{project_id}/access/users", data={
                "user_id": [grantee], "access_level": "maintainer"})
            self.assertEqual(resp.status_code, 302)
            self.db.session.expire_all()
            self.assertEqual(self.db.session.query(NativeProjectMember).filter_by(
                product_id=project_id, user_id=grantee).first().access_level, "maintainer")

    def test_sec_admin_is_not_given_an_implicit_owner_level(self):
        """The panel's role check is not a widened resolver: sec_admin keeps the level the grants give."""
        from services.access_service import get_project_access_level
        project_id, _ = self._project_panel_fixture()
        self.assertEqual(get_project_access_level(self.sec_admin, project_id), "viewer")


if __name__ == '__main__':
    unittest.main()
