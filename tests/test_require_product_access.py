"""
utils/auth.py: require_product_access() decorator — route-level coverage.
Exercises the finding_id / ra_id (including the fixed cross-product bundle
case) / missing-context / admin-bypass / insufficient-level paths through
real routes, since this decorator previously had zero dedicated test
coverage despite gating nearly every consequential action in the app.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _make_hierarchy(db, product_name="Prod A"):
    from models.native import (
        NativeProduct, NativeProject, NativeEngagement,
        NativeEnvironment, NativeScanTool, NativeTest,
    )
    pt = NativeProduct(name=f"Type for {product_name}")
    db.session.add(pt); db.session.flush()
    prod = NativeProject(name=product_name, prod_type_id=pt.id)
    db.session.add(prod); db.session.flush()
    proj = NativeEngagement(name=f"Proj for {product_name}", product_id=prod.id)
    db.session.add(proj); db.session.flush()
    # Every environment has `product_id` (the merge filled it for the old ones too); `project_id` is the legacy chain.
    env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id)
    db.session.add(env); db.session.flush()
    tool = db.session.query(NativeScanTool).filter_by(name="Trivy Scan").first()
    if not tool:
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool); db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test); db.session.flush()
    return prod, test


def _make_finding(db, test_id, title="CVE-Finding", severity="High"):
    from models.native import NativeFinding
    f = NativeFinding(test_id=test_id, title=title, severity=severity, date=date.today())
    db.session.add(f); db.session.flush()
    return f

from tests import pg_support


class RequireProductAccessTestCase(unittest.TestCase):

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

        from models.native import NativeAppUser, NativeProjectMember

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

        self.prod_a, self.test_a = _make_hierarchy(self.db, "Prod A")
        self.db.session.add(NativeProjectMember(product_id=self.prod_a.id, user_id=self.member.id, access_level="developer"))
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login_as(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True

    # -- finding_id resolution -------------------------------------------------

    def test_finding_id_branch_allows_member_with_sufficient_access(self):
        self._login_as(self.member)
        f = _make_finding(self.db, self.test_a.id)
        self.client.post(f"/finding/{f.id}/status", data={"type": "verified", "value": "true"})
        # 'developer' access satisfies the route's 'developer' requirement.
        self.db.session.refresh(f)
        self.assertTrue(f.verified)

    def test_finding_id_branch_denies_outsider(self):
        self._login_as(self.outsider)
        f = _make_finding(self.db, self.test_a.id)
        resp = self.client.post(f"/finding/{f.id}/status", data={"type": "verified", "value": "true"}, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.db.session.refresh(f)
        # Outsider has no access at all -> denied -> verified must not have flipped.
        self.assertFalse(f.verified)

    def test_finding_id_branch_resolves_post_merge_environment_without_engagement(self):
        """Regression: an environment created after the hierarchy merge has
        `product_id` set directly and no NativeEngagement row at all
        (`project_id` is None) -- the decorator must resolve access via
        `product_id`, not silently fail closed by only ever trying the
        legacy engagement chain (`.project_id` -> NativeEngagement ->
        `.product_id`), which every environment created since the merge
        lacks entirely."""
        from models.native import NativeEnvironment, NativeTest, NativeScanTool
        env = NativeEnvironment(name="post-merge-env", product_id=self.prod_a.id)
        self.db.session.add(env)
        self.db.session.flush()
        tool = self.db.session.query(NativeScanTool).filter_by(name="Trivy Scan").first()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        f = _make_finding(self.db, test.id)

        self._login_as(self.member)
        self.client.post(f"/finding/{f.id}/status", data={"type": "verified", "value": "true"})
        self.db.session.refresh(f)
        self.assertTrue(f.verified)

    # -- ra_id resolution (the fixed bug) --------------------------------------

    def test_ra_id_branch_allows_maintainer_on_single_product_bundle(self):
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeProjectMember
        membership = self.db.session.query(NativeProjectMember).filter_by(product_id=self.prod_a.id, user_id=self.member.id).first()
        membership.access_level = "maintainer"
        self.db.session.commit()

        f = _make_finding(self.db, self.test_a.id)
        ra = NativeRiskAcceptance(name="RA", proof="p", status="approved")
        self.db.session.add(ra); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
        f.risk_accepted = True; f.active = False
        self.db.session.commit()

        self._login_as(self.member)
        resp = self.client.get(f"/risk-acceptances/{ra.id}/edit")
        # Previously this always 403'd for non-admins due to the .findings[0].finding bug.
        self.assertEqual(resp.status_code, 200)

    def test_ra_id_branch_denies_outsider(self):
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        f = _make_finding(self.db, self.test_a.id)
        ra = NativeRiskAcceptance(name="RA", proof="p", status="approved")
        self.db.session.add(ra); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
        f.risk_accepted = True; f.active = False
        self.db.session.commit()

        self._login_as(self.outsider)
        resp = self.client.get(f"/risk-acceptances/{ra.id}/edit", follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        # Redirected away with an access-denied flash rather than rendering the edit form.
        self.assertNotIn(b"Bundle Details", resp.data)

    def test_ra_id_branch_cross_product_requires_access_on_every_product(self):
        """A bundle spanning two products must require the access level on BOTH,
        not just the first finding's product."""
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeProjectMember
        prod_b, test_b = _make_hierarchy(self.db, "Prod B")
        f_a = _make_finding(self.db, self.test_a.id, title="A")
        f_b = _make_finding(self.db, test_b.id, title="B")

        # member is maintainer on Prod A only.
        membership = self.db.session.query(NativeProjectMember).filter_by(product_id=self.prod_a.id, user_id=self.member.id).first()
        membership.access_level = "maintainer"
        self.db.session.commit()

        ra = NativeRiskAcceptance(name="Cross RA", proof="p", status="approved")
        self.db.session.add(ra); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f_a.id))
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f_b.id))
        f_a.risk_accepted = True; f_a.active = False
        f_b.risk_accepted = True; f_b.active = False
        self.db.session.commit()

        self._login_as(self.member)
        resp = self.client.get(f"/risk-acceptances/{ra.id}/edit", follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn(b"Bundle Details", resp.data, "must be denied: no access to Prod B")

        # Grant maintainer on Prod B too -> now it should succeed.
        self.db.session.add(NativeProjectMember(product_id=prod_b.id, user_id=self.member.id, access_level="maintainer"))
        self.db.session.commit()
        resp2 = self.client.get(f"/risk-acceptances/{ra.id}/edit")
        self.assertEqual(resp2.status_code, 200)
        self.assertIn(b"Bundle Details", resp2.data)

    # -- global admin bypass ----------------------------------------------------

    def test_admin_bypasses_all_checks(self):
        f = _make_finding(self.db, self.test_a.id)
        self._login_as(self.admin)
        resp = self.client.post(f"/finding/{f.id}/status", data={"type": "verified", "value": "true"})
        self.db.session.refresh(f)
        self.assertTrue(f.verified)

    # -- sec_admin bypass --------------------------------------------------------
    # Regression: sec_admin's fallback for products they aren't a team member
    # of is deliberately 'viewer' (read-only) elsewhere in this decorator —
    # but that meant sec_admin, whose whole role is security oversight, was
    # blocked from every write action this decorator gates (editing a Risk
    # Acceptance, marking a finding verified, etc.) for any product outside
    # their own team memberships. Confirmed against production: a sec_admin
    # trying to update a finding's status got redirected with "Access denied:
    # insufficient privileges for this action." Fixed by adding sec_admin to
    # the decorator's top-level bypass alongside admin.

    def test_sec_admin_bypasses_all_checks(self):
        f = _make_finding(self.db, self.test_a.id)
        self._login_as(self.sec_admin)
        resp = self.client.post(f"/finding/{f.id}/status", data={"type": "verified", "value": "true"})
        self.db.session.refresh(f)
        self.assertTrue(f.verified)

    # -- missing context fails closed -------------------------------------------

    def test_missing_context_fails_closed(self):
        self._login_as(self.outsider)
        resp = self.client.post("/finding/99999999/status", data={"type": "verified", "value": "true"}, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

    # -- issue #141 regression: link_gitlab_issue requires developer+ ----------

    def test_link_gitlab_issue_requires_developer_grant(self):
        f = _make_finding(self.db, self.test_a.id)
        self._login_as(self.outsider)
        resp = self.client.post(f"/finding/{f.id}/issue", data={"project_path": "sec/p"}, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        from models.dashboard import IssueLink
        linked = self.db.session.query(IssueLink).filter_by(
            finding_id=f.id,
        ).first()
        self.assertIsNone(linked)

        self._login_as(self.member)
        resp = self.client.post(f"/finding/{f.id}/issue", data={"project_path": "sec/p"}, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

    # -- /project/<id> family: project_id kwarg is actually a NativeProject id ---

    def test_team_only_member_can_open_project_page(self):
        from models.native import NativeTeam, NativeTeamMember, NativeProjectTeam, NativeProduct, NativeProject

        extra_pt = NativeProduct(name="Extra Type For Offset")
        self.db.session.add(extra_pt); self.db.session.flush()
        self.db.session.add(NativeProject(name="Decoy Product (no project)", prod_type_id=extra_pt.id))
        self.db.session.commit()

        team_prod, _team_test = _make_hierarchy(self.db, "Team Product")

        team = NativeTeam(name="Team Only")
        self.db.session.add(team); self.db.session.flush()
        self.db.session.add(NativeTeamMember(team_id=team.id, user_id=self.outsider.id, role="member"))
        self.db.session.add(NativeProjectTeam(product_id=team_prod.id, team_id=team.id, access_level="owner"))
        self.db.session.commit()

        self._login_as(self.outsider)
        resp = self.client.get(f"/project/{team_prod.id}")

        self.assertEqual(resp.status_code, 200)

    def test_team_only_member_can_edit_project_settings(self):
        from models.native import NativeTeam, NativeTeamMember, NativeProjectTeam, NativeProduct, NativeProject

        extra_pt = NativeProduct(name="Extra Type For Offset 2")
        self.db.session.add(extra_pt); self.db.session.flush()
        self.db.session.add(NativeProject(name="Decoy Product (no project) 2", prod_type_id=extra_pt.id))
        self.db.session.commit()

        team_prod, _team_test = _make_hierarchy(self.db, "Team Product Edit")

        team = NativeTeam(name="Team Only Edit")
        self.db.session.add(team); self.db.session.flush()
        self.db.session.add(NativeTeamMember(team_id=team.id, user_id=self.outsider.id, role="member"))
        self.db.session.add(NativeProjectTeam(product_id=team_prod.id, team_id=team.id, access_level="owner"))
        self.db.session.commit()

        self._login_as(self.outsider)
        resp = self.client.post(f"/project/{team_prod.id}/settings", data={"criticality": "high"})

        # 302 (redirect back to the project page after a successful save) --
        # not the access-denied redirect to dashboard.index, and no 500.
        self.assertEqual(resp.status_code, 302)
        self.assertIn(f"/project/{team_prod.id}", resp.headers.get("Location", ""))

    def test_non_member_gets_baseline_viewer_on_project_page(self):
        """Policy: any authenticated user can view any project (baseline
        'viewer'), even with zero membership (direct or team). Confirms the
        product_id routing resolves this via the same path as a real grant,
        rather than denying outright."""
        self._login_as(self.outsider)
        resp = self.client.get(f"/project/{self.prod_a.id}", follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Prod A", resp.data)

    def test_non_member_still_denied_project_settings_write(self):
        """Baseline viewer must not extend to write actions -- updating
        project settings still requires an explicit 'maintainer'+ grant."""
        self._login_as(self.outsider)
        resp = self.client.post(f"/project/{self.prod_a.id}/settings", data={"criticality": "high"}, follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        self.db.session.refresh(self.prod_a)
        self.assertEqual(self.prod_a.criticality, 'none')

    # -- scan_report_schedule (RPT-04): by the schedule row's project_id ---------

    def _schedule(self):
        from models.native import NativeEnvironment, NativeScanReportSchedule
        env = self.db.session.get(NativeEnvironment, self.test_a.environment_id)
        env.product_id = self.prod_a.id
        row = NativeScanReportSchedule(environment_id=env.id, project_id=self.prod_a.id, cadence="weekly", weekday=0,
                                       options={"run": "latest"}, created_by_id=self.admin.id)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def _switch_to(self, user):
        """Log in as `user` within one test."""
        self._login_as(user)

    def _assert_hidden(self, resp):
        """Review 088: a schedule the caller may not see answers as a missing one, 404 with no flash."""
        self.assertEqual(resp.status_code, 404)
        with self.client.session_transaction() as sess:
            self.assertFalse(sess.get("_flashes"))

    def test_scan_report_schedule_resource_needs_an_owner_grant_on_the_rows_project(self):
        from models.native import NativeProjectMember
        schedule_id = self._schedule()
        url = f"/reports/scan/schedules/{schedule_id}/edit"
        for user in (self.member, self.outsider):            # developer grant, no grant
            self._switch_to(user)
            self._assert_hidden(self.client.get(url))
            self._assert_hidden(self.client.post(f"/reports/scan/schedules/{schedule_id}/disable"))
        grant = self.db.session.query(NativeProjectMember).filter_by(user_id=self.member.id).one()
        grant.access_level = "owner"
        self.db.session.commit()
        self._switch_to(self.member)
        self.assertEqual(self.client.get(url).status_code, 200)

    def test_scan_report_schedule_resource_admin_bypass_and_unknown_id(self):
        schedule_id = self._schedule()
        for user in (self.admin, self.sec_admin):
            self._switch_to(user)
            self.assertEqual(self.client.get(f"/reports/scan/schedules/{schedule_id}/edit").status_code, 200)
        self._switch_to(self.member)
        # An unknown schedule answers as a hidden one (review 088).
        self._assert_hidden(self.client.get("/reports/scan/schedules/999999/edit"))


if __name__ == "__main__":
    unittest.main()
