"""KC-03 follow-ups (internal plan KC-03, Ilerleme 2026-10-14, follow-ups).

- A role group the realm lacks: the Users page names the group and says an admin creates it as a top-level group;
  the exception's own text and class stay out of the page, the reference stays in the log.
- The keycloak sync job warns (a partial run in Job Health) when a role group is missing as a top-level group.
- A manager reads the whole scan history, as an admin does, and the Scans group of the sidebar carries the history
  only; the run, schedule and integration pages stay out of the menu and the run button is gone.
(The sign-in's `role_change` audit row is in tests/test_login_shapes.py, ShapeH_ManagerRole.)
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.test_kc_03_manager_role import _ManagerApp


class MissingGroupTestCase(_ManagerApp):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from models import NativeAppUser, User
        u = User(id="adm", name="adm person", email="adm@example.com")
        u.role = "admin"
        cls.db.session.add(u)
        cls.db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username="adm"))
        cls.db.session.commit()

    def service(self, missing=("manager",)):
        from services.keycloak_service import KeycloakGroupMissing, KeycloakService
        kc = KeycloakService(MagicMock())
        kc._resolve_keycloak_id = MagicMock(return_value="kc-id")
        kc.get_user_groups = MagicMock(return_value=[])

        def group_id(name):
            if name in missing:
                raise KeycloakGroupMissing(name)
            return f"id-{name}"
        kc._get_group_id = MagicMock(side_effect=group_id)
        return kc

    def test_set_user_role_names_the_missing_group_and_who_creates_it(self):
        ok, message = self.service().set_user_role("kc-id", "manager")
        self.assertFalse(ok)
        self.assertIn('"manager"', message)
        self.assertIn("top-level group", message)
        self.assertIn("An admin must create it", message)
        self.assertRegex(message, r"reference [0-9a-f]{12}")
        self.assertNotIn("not found in realm", message)
        self.assertNotIn("KeycloakGroupMissing", message)

    def test_the_reference_is_logged_with_the_exception(self):
        with self.assertLogs("utils.errors", level="ERROR") as logs:
            ok, message = self.service().set_user_role("kc-id", "manager")
        reference = message.rsplit("reference ", 1)[1].rstrip(").")
        self.assertTrue(any(reference in line and "KeycloakGroupMissing" in line for line in logs.output))

    def test_another_failure_keeps_the_fixed_reason(self):
        kc = self.service()
        kc._apply_role_groups = MagicMock(side_effect=RuntimeError("secret-looking detail"))
        ok, message = kc.set_user_role("kc-id", "manager")
        self.assertFalse(ok)
        self.assertIn("the group change was not applied", message)
        self.assertNotIn("secret-looking", message)

    def test_the_users_page_shows_it(self):
        self.app.config["KEYCLOAK_SERVICE"] = self.service()
        try:
            self.login("adm")
            res = self.client.post("/config/users/plain/role", data={"role": "manager"}, follow_redirects=True)
        finally:
            self.app.config.pop("KEYCLOAK_SERVICE", None)
        html = res.get_data(as_text=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn("Keycloak sync failed", html)
        self.assertIn("top-level group", html)
        self.assertIn("An admin must create it", html)
        self.assertNotIn("not found in realm", html)
        self.assertEqual(self.user("plain").role, "user", "the role is not changed when Keycloak was not")


class MissingRoleGroupsTestCase(_ManagerApp):

    def kc(self, missing):
        from services.keycloak_service import KeycloakGroupMissing, KeycloakService
        kc = KeycloakService(MagicMock())

        def group_id(name):
            if name in missing:
                raise KeycloakGroupMissing(name)
            return f"id-{name}"
        kc._get_group_id = MagicMock(side_effect=group_id)
        return kc

    def test_it_names_every_role_group_the_realm_lacks(self):
        self.assertEqual(self.kc({"manager", "sec-admin"}).missing_role_groups(), ["manager", "sec-admin"])
        self.assertEqual(self.kc(set()).missing_role_groups(), [])

    def test_the_configured_manager_group_is_the_one_checked(self):
        from services.settings_service import SettingsService
        SettingsService().set("KEYCLOAK_MANAGER_GROUP", "leads")
        try:
            kc = self.kc({"leads"})
            self.assertEqual(kc.missing_role_groups(), ["leads"])
            asked = {call.args[0] for call in kc._get_group_id.call_args_list}
            self.assertEqual(asked, {"admin", "sec-admin", "product-owner", "leads"})
        finally:
            SettingsService().set("KEYCLOAK_MANAGER_GROUP", "manager")

    def test_a_keycloak_that_cannot_be_asked_says_nothing(self):
        kc = self.kc(set())
        kc._get_group_id = MagicMock(side_effect=RuntimeError("down"))
        self.assertEqual(kc.missing_role_groups(), [])

    def test_the_sync_hands_the_missing_groups_to_its_caller(self):
        from services.keycloak_service import KeycloakService
        kc = KeycloakService(MagicMock())
        kc.get_all_users = MagicMock(return_value=[{"id": "kc-x", "email": "x@example.com", "firstName": "x"}])
        kc.get_user_groups = MagicMock(return_value=[])
        kc.missing_role_groups = MagicMock(return_value=["manager"])
        self.assertEqual(kc.sync_local_users(self.db.session), ["manager"])
        kc.get_all_users = MagicMock(return_value=[])
        self.assertEqual(kc.sync_local_users(self.db.session), [])


class ScanHistoryTestCase(_ManagerApp):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from models import NativeAppUser, User
        from models.manual_scan import ManualScanJob
        from models.native import NativeEnvironment
        u = User(id="adm", name="adm person", email="adm@example.com")
        u.role = "admin"
        cls.db.session.add(u)
        cls.db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username="adm"))
        from tests.manual_scan_test_utils import TRIVY_SHA
        env = cls.db.session.query(NativeEnvironment).filter_by(product_id=cls.project_b.id).one()
        cls.job_b = ManualScanJob(environment_id=env.id, project_id=cls.project_b.id,
                                  status=ManualScanJob.STATUS_SUCCEEDED, ref="main",
                                  commit_sha=TRIVY_SHA, scm_host="gitlab.example.com", scm_project_path="org/repo")
        # a job whose project is unknown: an admin lists it, so a manager does too
        cls.job_orphan = ManualScanJob(environment_id=env.id, project_id=None,
                                       status=ManualScanJob.STATUS_SUCCEEDED, ref="main",
                                       commit_sha=TRIVY_SHA, scm_host="gitlab.example.com",
                                       scm_project_path="org/repo")
        cls.db.session.add_all([cls.job_b, cls.job_orphan])
        cls.db.session.commit()
        cls.job_b_id, cls.job_orphan_id = cls.job_b.id, cls.job_orphan.id

    def listing(self, uid):
        self.login(uid)
        res = self.client.get("/scans")
        self.assertEqual(res.status_code, 200)
        return res.get_data(as_text=True)

    def test_a_manager_lists_the_same_jobs_as_an_admin(self):
        mgr, adm = self.listing("mgr"), self.listing("adm")
        for html in (mgr, adm):
            self.assertIn(f"#{self.job_b_id}<", html.replace(" ", "").replace("\n", ""))
            self.assertIn(f"#{self.job_orphan_id}<", html.replace(" ", "").replace("\n", ""))

    def test_a_plain_user_without_a_grant_still_sees_only_their_projects(self):
        # a control: the unrestricted read scope is for admin, sec_admin and manager only
        html = self.listing("plain").replace(" ", "").replace("\n", "")
        self.assertNotIn(f"#{self.job_orphan_id}<", html)

    def test_a_manager_opens_a_job_but_gets_no_control(self):
        self.login("mgr")
        res = self.client.get(f"/scans/{self.job_b_id}")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertNotIn("/retry", html)
        self.assertNotIn("/cancel", html)

    def test_the_history_page_has_no_run_button_for_a_manager_and_keeps_it_for_an_admin(self):
        with self.app.test_request_context():
            from flask import url_for
            run = url_for("manual_scans.run_scan_form")
        self.assertNotIn(f'href="{run}"', self.listing("mgr").split("</aside>")[1])
        self.assertIn(f'href="{run}"', self.listing("adm").split("</aside>")[1])

    def test_a_manager_cannot_start_a_scan_or_see_a_runnable_environment(self):
        from routes.manual_scans import _runnable_environments
        self.login("mgr")
        with self.app.test_request_context("/scans/run"):
            from flask_login import login_user
            login_user(self.user("mgr"))
            self.assertEqual(_runnable_environments(), [])
        self.assertEqual(self.client.post("/scans/run", data={}).status_code, 403)

    def test_the_scans_group_carries_the_history_only(self):
        sidebar = self.listing("mgr").split("</aside>")[0]
        # NAV-01 part 2 (K2): Scans is a flat section; its links end in the label and whitespace.
        self.assertIn('<span class="nav-section-title">Scans</span>', sidebar)
        self.assertRegex(sidebar, r"</svg>\s*Scan history\s*</a>")
        for gone in ("Run scan", "Schedules", "API integration", "Import API", "CI integration"):
            with self.subTest(gone=gone):
                self.assertNotRegex(sidebar, r"</svg>\s*%s\s*</a>" % gone)

    def test_an_admin_keeps_the_whole_group(self):
        sidebar = self.listing("adm").split("</aside>")[0]
        for kept in ("Scan history", "Run scan", "Schedules", "API integration", "Import API", "CI integration"):
            with self.subTest(kept=kept):
                self.assertRegex(sidebar, r"</svg>\s*%s\s*</a>" % kept)

    # The Scans area for a manager: the history pages open, no write endpoint of the blueprint does.
    #: Every write endpoint `routes/manual_scans.py` has today, so a rule dropped from the walk is noticed.
    WRITE_ENDPOINTS = {
        "manual_scans.run_scan_submit", "manual_scans.preview_scan", "manual_scans.schedules",
        "manual_scans.delete_schedule", "manual_scans.retry_job",
        "manual_scans.cancel_job",
    }

    def _manual_scan_write_rules(self):
        from tests.test_kc_03_manager_role import GuardTestCase
        found = set()
        for rule in self.app.url_map.iter_rules():
            if not rule.endpoint.startswith("manual_scans."):
                continue
            for method in sorted((rule.methods or set()) & {"POST", "PUT", "PATCH", "DELETE"}):
                found.add((rule.endpoint, method, GuardTestCase._path(self, rule)))
        return sorted(found)

    def test_the_history_pages_answer_200_to_a_manager(self):
        self.login("mgr")
        for path in ("/scans", f"/scans/{self.job_b_id}", f"/scans/{self.job_b_id}/status.json",
                     f"/scans/{self.job_b_id}/attempts.json"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_every_write_endpoint_of_manual_scans_answers_403_to_a_manager(self):
        rules = self._manual_scan_write_rules()
        self.assertTrue(self.WRITE_ENDPOINTS <= {endpoint for endpoint, _m, _p in rules},
                        "a manual-scans write endpoint is no longer in the walk")
        self.login("mgr")
        for endpoint, method, path in rules:
            with self.subTest(endpoint=endpoint, method=method, path=path):
                res = self.client.open(path, method=method, data={"x": "1"})
                self.assertEqual(res.status_code, 403)


class NavLabelTestCase(_ManagerApp):

    def test_the_leaderboard_menu_item_reads_team_leaderboard(self):
        self.login("sec")
        html = self.client.get("/").get_data(as_text=True).split("</aside>")[0]
        self.assertIn("Team leaderboard", html)


if __name__ == "__main__":
    unittest.main()
