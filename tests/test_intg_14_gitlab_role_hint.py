"""INTG-14 part D: the account's GitLab role in repository discovery, and the binding check's role warning.

- `scopes.gitlab_access_level` reads `permissions` of the single project read: the larger of the project and group
  role; absent `permissions` is None (not read), neither role is 0 (not a member).
- `scopes.role_hint`: Reporter or higher is enough; Guest/Planner asks for Reporter; not a member (0) with an internal or
  public project says what still works (K43 a); an unread role (None) and other providers say nothing.
- `GitLabService._project_detail` carries `access_level`; the `simple=true` list has none, so no row of the list claims a
  membership it did not read.
- The list page shows the role chip only for a project it read one by one (the path lookup) and says why the list has
  none; the review step shows the chip and the sentence; both keep the visibility chips. Other providers are unchanged.
- The binding check warns (`low_access`, never blocks) for a role below Reporter and for no role at all, and not when
  GitLab sends no `permissions`.
- INTG-14-F1: an instance administrator's token gets no role in a project it is not a member of; discovery reads `GET
  /user` once per page (`is_admin`), and the chip then says "Administrator" with the line that every feature works. A
  failed read or a non-administrator changes nothing.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support  # noqa: E402
from tests.integrations.recorder import Answer  # noqa: E402
from tests.intg05_support import BindingCase, gitlab_project  # noqa: E402

HOST = "https://gitlab.example.com"


def detail(pid, path, access=None, visibility="internal"):
    return {"id": pid, "path_with_namespace": path, "namespace_full_path": path.rsplit("/", 1)[0],
            "name": path.rsplit("/", 1)[-1], "web_url": f"{HOST}/{path}", "default_branch": "main",
            "visibility": visibility, "access_level": access}


class FakeGitLab:
    DISCOVERY_MAX_PAGES = 50
    gitlab_url = HOST

    def __init__(self, listed, hidden=(), admin=False):
        self.listed = {p["id"]: p for p in listed}
        self.hidden = {p["path_with_namespace"]: p for p in hidden}
        self.admin = admin
        self.user_reads = 0

    def token_is_admin(self, token):
        """`GitLabService.token_is_admin`: one `GET /user`; a failed read is False (an Exception is the fake's failure)."""
        self.user_reads += 1
        if isinstance(self.admin, Exception):
            raise self.admin
        return self.admin

    def list_project_details(self, token):
        return list(self.listed.values()), False

    def get_project_detail(self, token, ref):
        if isinstance(ref, int) or str(ref).isdigit():
            return self.listed.get(int(ref)) or next(
                (p for p in self.hidden.values() if p["id"] == int(ref)), None)
        for project in list(self.listed.values()) + list(self.hidden.values()):
            if project["path_with_namespace"] == ref:
                return project
        return None


class AccessLevelTestCase(unittest.TestCase):

    def test_the_larger_of_the_project_and_group_role_wins(self):
        from services.integrations.scopes import gitlab_access_level
        self.assertEqual(gitlab_access_level({"project_access": {"access_level": 20},
                                              "group_access": {"access_level": 40}}), 40)
        self.assertEqual(gitlab_access_level({"project_access": {"access_level": 30}, "group_access": None}), 30)
        self.assertEqual(gitlab_access_level({"project_access": None, "group_access": {"access_level": 10}}), 10)

    def test_no_role_is_zero_and_no_permissions_object_is_none(self):
        from services.integrations.scopes import gitlab_access_level
        self.assertEqual(gitlab_access_level({"project_access": None, "group_access": None}), 0)
        self.assertEqual(gitlab_access_level({}), 0)
        for value in (None, "x", []):
            self.assertIsNone(gitlab_access_level(value))

    def test_project_detail_carries_the_level_and_the_simple_list_does_not(self):
        from services.gitlab_service import GitLabService
        base = {"id": 7, "path_with_namespace": "monarch/portal", "visibility": "internal"}
        member = GitLabService._project_detail(
            dict(base, permissions={"project_access": {"access_level": 20}, "group_access": None}))
        stranger = GitLabService._project_detail(
            dict(base, permissions={"project_access": None, "group_access": None}))
        listed = GitLabService._project_detail(base)
        self.assertEqual((member["access_level"], stranger["access_level"]), (20, 0))
        self.assertIsNone(listed["access_level"])

    def test_the_repository_carries_it(self):
        from services.integrations.scm.gitlab import repository_info
        self.assertEqual(repository_info(detail(1, "g/p", access=30)).access_level, 30)
        self.assertEqual(repository_info(detail(1, "g/p", access=0)).access_level, 0)
        self.assertIsNone(repository_info({"id": 1, "path_with_namespace": "g/p"}).access_level)


class RoleHintTestCase(unittest.TestCase):

    def setUp(self):
        from app import create_app
        self.app = create_app()
        self.ctx = self.app.test_request_context()
        self.ctx.push()

    def tearDown(self):
        self.ctx.pop()

    def test_reporter_and_above_are_enough(self):
        from services.integrations.scopes import role_hint
        for level, name in ((50, "Owner"), (40, "Maintainer"), (30, "Developer"), (25, "Security Manager"),
                            (20, "Reporter")):
            hint = role_hint("gitlab", level, "private")
            self.assertEqual(hint.label, f"Role: {name}")
            self.assertTrue(hint.reporter)
            self.assertIn("open and close issues", hint.line)

    def test_issues_off_drops_the_issue_part(self):
        from services.integrations.scopes import role_hint
        self.assertNotIn("issues", role_hint("gitlab", 30, "private", issues_enabled=False).line)

    def test_guest_and_planner_are_asked_to_become_reporter(self):
        from services.integrations.scopes import role_hint
        for level, name in ((10, "Guest"), (15, "Planner")):
            hint = role_hint("gitlab", level, "internal")
            self.assertEqual(hint.label, f"Role: {name}")
            self.assertFalse(hint.reporter)
            self.assertIn("Make the account Reporter", hint.line)
            self.assertEqual(hint.dot, "var(--warning)")

    def test_not_a_member_of_an_internal_or_public_project_still_works_read_only(self):
        from services.integrations.scopes import role_hint
        for visibility in ("internal", "public", None):
            hint = role_hint("gitlab", 0, visibility)
            self.assertEqual(hint.label, "Not a member: read only")
            self.assertFalse(hint.reporter)
            self.assertIn("discovery, scans and dependency updates work", hint.line)
            self.assertIn("add the service account as Reporter", hint.line)

    def test_not_a_member_of_a_private_project_is_the_administrator_case(self):
        from services.integrations.scopes import role_hint
        self.assertIn("administrator", role_hint("gitlab", 0, "private").line)

    def test_nothing_to_say_when_the_role_was_not_read_or_the_provider_has_none(self):
        from services.integrations.scopes import role_hint
        self.assertIsNone(role_hint("gitlab", None, "internal"))
        for provider in ("github", "azure_devops", "bitbucket"):
            self.assertIsNone(role_hint(provider, 30, "private"))


class AdministratorRoleHintTestCase(unittest.TestCase):

    def setUp(self):
        from app import create_app
        self.app = create_app()
        self.ctx = self.app.test_request_context()
        self.ctx.push()

    def tearDown(self):
        self.ctx.pop()

    def test_an_administrator_below_reporter_or_unread_is_administrator(self):
        from services.integrations.scopes import role_hint
        for level in (None, 0, 10, 15):
            for visibility in ("private", "internal", None):
                hint = role_hint("gitlab", level, visibility, administrator=True)
                self.assertEqual(hint.label, "Administrator")
                self.assertTrue(hint.reporter)
                self.assertEqual(hint.dot, "var(--ok)")
                self.assertIn("every feature works", hint.line)

    def test_a_real_role_of_reporter_or_higher_is_kept(self):
        from services.integrations.scopes import role_hint
        self.assertEqual(role_hint("gitlab", 40, "private", administrator=True).label, "Role: Maintainer")

    def test_not_an_administrator_changes_nothing(self):
        from services.integrations.scopes import role_hint
        self.assertEqual(role_hint("gitlab", 0, "internal").label, "Not a member: read only")
        self.assertIsNone(role_hint("gitlab", None, "internal"))

    def test_other_providers_stay_silent(self):
        from services.integrations.scopes import role_hint
        for provider in ("github", "azure_devops", "bitbucket"):
            self.assertIsNone(role_hint(provider, 0, "private", administrator=True))

    def test_the_provider_reads_is_admin_from_user_and_only_a_clear_true_counts(self):
        from services.integrations.scm.gitlab import GitLabScmProvider
        for body, status, expected in (({"username": "root", "is_admin": True}, 200, True),
                                       ({"username": "dev", "is_admin": False}, 200, False),
                                       ({"username": "dev"}, 200, False),
                                       ({"username": "root", "is_admin": "true"}, 200, False),
                                       ({"message": "403"}, 403, False)):
            http = mock.Mock()
            http.get.return_value = mock.Mock(status_code=status, json=mock.Mock(return_value=body))
            self.assertIs(GitLabScmProvider(mock.Mock(), http).account_is_admin(), expected, body)
            self.assertEqual([c.args for c in http.get.call_args_list], [("/user",)])

    def test_a_user_read_that_raises_is_not_an_administrator(self):
        from services.integrations.http import IntegrationRequestError
        from services.integrations.scm.gitlab import GitLabScmProvider
        http = mock.Mock()
        http.get.side_effect = IntegrationRequestError(mock.Mock())
        self.assertIs(GitLabScmProvider(mock.Mock(), http).account_is_admin(), False)


class DiscoveryPagesTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["API_KEY"] = "intg14d-token"
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.app.config["CACHE"] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        self.db = db
        self.admin = User(id="intg14d-admin", name="Intg14d Admin", email="intg14d-admin@test.com")
        self.admin.role, self.admin.locale = "admin", "en"
        db.session.add(self.admin)
        db.session.commit()
        self.token = mock.patch("utils.auth.get_gitlab_token", return_value="glpat-test")
        self.token.start()

    def tearDown(self):
        self.token.stop()
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop("API_KEY", None)

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin.id
            sess["_fresh"] = True

    def _get(self, query=""):
        self._login()
        return self.client.get("/config/discover-projects" + query)

    def _review(self, ids):
        self._login()
        return self.client.post("/config/discover-projects", data={"step": "review", "project_ids": ids})

    def _gitlab(self, listed, hidden=(), admin=False):
        fake = FakeGitLab(listed, hidden, admin=admin)
        self.app.config["GITLAB_SERVICE"] = fake
        return fake

    def test_the_list_claims_no_role_and_says_why(self):
        self._gitlab([detail(1, "monarch/portal"), detail(2, "monarch/api")])
        html = self._get().data.decode()
        self.assertNotIn("data-role-chip", html)
        self.assertNotIn("Not a member", html)
        self.assertIn("data-discovery-role-note", html)
        self.assertIn("The list is read without roles", html)
        self.assertIn("the role shows for a project you look up by path and on the review step", html)

    def test_a_looked_up_project_shows_its_role_chip_beside_the_visibility(self):
        self._gitlab([detail(1, "monarch/portal")], hidden=[detail(5, "monarch/secret", access=0)])
        html = self._get("?lookup=monarch/secret").data.decode()
        self.assertIn("data-looked-up", html)
        self.assertEqual(html.count("data-role-chip"), 1)
        self.assertIn("Not a member: read only", html)
        self.assertIn("Internal", html)
        self.assertIn('data-role-reporter="false"', html)

    def test_a_looked_up_reporter_gets_a_role_chip_and_the_list_rows_none(self):
        self._gitlab([detail(1, "monarch/portal")], hidden=[detail(5, "monarch/secret", access=20)])
        html = self._get("?lookup=monarch/secret").data.decode()
        self.assertEqual(html.count("data-role-chip"), 1)
        self.assertIn("Role: Reporter", html)
        self.assertIn('data-role-reporter="true"', html)

    def test_the_review_step_shows_the_chip_and_the_sentence(self):
        self._gitlab([detail(1, "monarch/portal", access=0), detail(2, "monarch/api", access=30),
                      detail(3, "monarch/old", access=10)])
        resp = self._review(["1", "2", "3"])
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:600])
        self.assertEqual(html.count("data-role-line"), 3)
        self.assertIn("Not a member: read only", html)
        self.assertIn("Role: Developer", html)
        self.assertIn("Role: Guest", html)
        self.assertIn("for issues add the service account as Reporter", html)
        self.assertIn("Enough to read the code and to open and close issues.", html)
        self.assertIn("Make the account Reporter", html)
        # Not blocked: the import form is still there with every row, and no row error was added by the role.
        self.assertEqual(html.count("data-discovery-row="), 3)
        self.assertNotIn("data-row-error", html)

    def test_a_row_without_a_read_role_shows_nothing(self):
        self._gitlab([detail(1, "monarch/portal")])
        html = self._review(["1"]).data.decode()
        self.assertNotIn("data-role-chip", html)
        self.assertNotIn("data-role-line", html)

    def test_an_administrator_token_reads_administrator_on_the_review_step(self):
        fake = self._gitlab([detail(1, "monarch/portal", access=0), detail(2, "monarch/api", access=30),
                             detail(3, "monarch/old", access=10)], admin=True)
        html = self._review(["1", "2", "3"]).data.decode()
        self.assertEqual(html.count("data-role-chip"), 3)
        self.assertEqual(html.count("data-role-reporter=\"true\""), 3)
        self.assertIn("Role: Developer", html)
        self.assertNotIn("Not a member", html)
        self.assertNotIn("Role: Guest", html)
        self.assertIn("every feature works in this project", html)
        self.assertEqual(fake.user_reads, 1)

    def test_a_non_administrator_review_is_unchanged(self):
        fake = self._gitlab([detail(1, "monarch/portal", access=0)], admin=False)
        html = self._review(["1"]).data.decode()
        self.assertIn("Not a member: read only", html)
        self.assertNotIn("Administrator", html)
        self.assertEqual(fake.user_reads, 1)

    def test_a_failed_user_read_leaves_the_review_unchanged(self):
        fake = self._gitlab([detail(1, "monarch/portal", access=0)], admin=RuntimeError("boom"))
        resp = self._review(["1"])
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:600])
        self.assertIn("Not a member: read only", html)
        self.assertNotIn("Administrator", html)
        self.assertEqual(fake.user_reads, 1)

    def test_an_administrator_list_shows_the_chip_on_every_row_with_one_user_read(self):
        fake = self._gitlab([detail(1, "monarch/portal"), detail(2, "monarch/api"), detail(3, "monarch/old")],
                            admin=True)
        html = self._get().data.decode()
        self.assertEqual(html.count("data-role-chip"), 3)
        self.assertEqual(html.count('data-role-reporter="true"'), 3)
        self.assertIn("data-discovery-admin-note", html)
        self.assertNotIn("data-discovery-role-note", html)
        self.assertEqual(fake.user_reads, 1)

    def test_a_non_administrator_list_is_unchanged_with_one_user_read(self):
        fake = self._gitlab([detail(1, "monarch/portal"), detail(2, "monarch/api")], admin=False)
        html = self._get().data.decode()
        self.assertNotIn("data-role-chip", html)
        self.assertIn("data-discovery-role-note", html)
        self.assertNotIn("data-discovery-admin-note", html)
        self.assertEqual(fake.user_reads, 1)

    def test_a_failed_user_read_leaves_the_list_unchanged(self):
        fake = self._gitlab([detail(1, "monarch/portal")], admin=RuntimeError("boom"))
        resp = self._get()
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode()
        self.assertNotIn("data-role-chip", html)
        self.assertIn("data-discovery-role-note", html)
        self.assertEqual(fake.user_reads, 1)

    def test_an_administrator_lookup_of_a_non_member_project_says_administrator(self):
        fake = self._gitlab([detail(1, "monarch/portal")], hidden=[detail(5, "monarch/secret", access=0)], admin=True)
        html = self._get("?lookup=monarch/secret").data.decode()
        self.assertIn("data-looked-up", html)
        self.assertIn("Administrator", html)
        self.assertNotIn("Not a member", html)
        self.assertEqual(fake.user_reads, 1)

    def test_the_administrator_chip_speaks_turkish(self):
        self._gitlab([detail(1, "monarch/portal", access=0)], admin=True)
        self.admin.locale = "tr"
        self.db.session.commit()
        import flask_babel
        flask_babel.refresh()
        html = self._review(["1"]).data.decode()
        self.assertIn("Hesap bu kurulumun yöneticisidir: bu projede her özellik çalışır.", html)

    def test_the_review_step_speaks_turkish(self):
        self._gitlab([detail(1, "monarch/portal", access=0)])
        self.admin.locale = "tr"
        self.db.session.commit()
        import flask_babel
        flask_babel.refresh()
        html = self._review(["1"]).data.decode()
        self.assertNotIn("Not a member: read only", html)
        self.assertIn("data-role-chip", html)


class BindingWarningTestCase(BindingCase):

    def save(self, ref=None):
        from tests.intg02c_support import PROJECT
        from services.issue_binding_service import save_binding
        from utils.audit import human_actor
        return save_binding(self.project_id, self.connection.id, ref or PROJECT,
                            actor=human_actor(self.people['owner']))

    def _warnings(self, answer):
        self.answer_project(answer)
        _binding, validation, _created = self.save()
        self.assertTrue(validation.ok)
        return validation.warnings

    def test_no_role_at_all_warns(self):
        body = gitlab_project(access=None).body
        body["permissions"] = {"project_access": None, "group_access": None}
        self.assertEqual(self._warnings(Answer(200, body)), ("low_access",))

    def test_a_group_role_of_reporter_does_not_warn(self):
        body = gitlab_project(access=10).body
        body["permissions"] = {"project_access": {"access_level": 10}, "group_access": {"access_level": 20}}
        self.assertEqual(self._warnings(Answer(200, body)), ())

    def test_guest_warns_and_a_missing_permissions_object_does_not(self):
        self.assertEqual(self._warnings(gitlab_project(access=10)), ("low_access",))
        self.assertEqual(self._warnings(gitlab_project(access=None)), ())

    def test_the_warning_names_what_breaks(self):
        from services.issue_binding_service import WARNING_TEXT
        text = str(WARNING_TEXT["low_access"])
        self.assertIn("Reporter", text)
        self.assertIn("confidential", text)
        self.assertIn("due date", text)


if __name__ == "__main__":
    unittest.main()
