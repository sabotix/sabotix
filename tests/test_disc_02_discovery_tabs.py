"""DISC-02: repository discovery tabs, filter markup, GitLab path lookup, and the GitLab list without `membership`.

- The list is two tab panels in one form: new repositories under Importable, `imported` / `renamed` / `host_differs`
  under Already imported; the tab labels carry the counts; an empty Importable panel says so.
- GitLab's project list is asked without `membership=true` (the token's memberships plus internal and public projects).
- The lookup (`?lookup=`, GitLab only): a path is read as it is, an address on the connection's host gives its path,
  a foreign host or a bad path is refused before any request, a 404 says which role the account needs, and a project
  already in the list is not repeated.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

HOST = "https://gitlab.example.com"


def detail(pid, path, name=None, branch="main"):
    return {"id": pid, "path_with_namespace": path, "namespace_full_path": path.rsplit("/", 1)[0],
            "name": name or path.rsplit("/", 1)[-1], "web_url": f"{HOST}/{path}", "default_branch": branch}


class FakeGitLab:
    """The calls discovery makes, with the real service's shapes; reads by path are recorded."""
    DISCOVERY_MAX_PAGES = 50
    gitlab_url = HOST

    def __init__(self, listed, hidden=()):
        self.listed = {p["id"]: p for p in listed}
        #: Readable by id or path, but not in the list (a project the list does not show).
        self.hidden = {p["path_with_namespace"]: p for p in hidden}
        self.reads = []

    def list_project_details(self, token):
        return list(self.listed.values()), False

    def get_project_detail(self, token, ref):
        self.reads.append(ref)
        if isinstance(ref, int) or str(ref).isdigit():
            return self.listed.get(int(ref))
        for project in list(self.listed.values()) + list(self.hidden.values()):
            if project["path_with_namespace"] == ref:
                return project
        return None


class LookupPathTestCase(unittest.TestCase):

    def test_a_path_or_an_address_on_the_connections_host_gives_its_path(self):
        from services.scm_discovery_service import gitlab_lookup_path as path
        hosts = ("gitlab.example.com",)
        self.assertEqual(path("monarch/portal", hosts), "monarch/portal")
        self.assertEqual(path("  /monarch/portal/ ", hosts), "monarch/portal")
        self.assertEqual(path("monarch/portal.git", hosts), "monarch/portal")
        self.assertEqual(path(f"{HOST}/monarch/sub/portal.git", hosts), "monarch/sub/portal")
        self.assertEqual(path(f"{HOST}/monarch/portal/-/tree/main/src?ref=x#top", hosts), "monarch/portal")
        self.assertEqual(path("HTTPS://GitLab.Example.Com/a/b", hosts), "a/b")

    def test_a_foreign_host_or_a_bad_path_is_refused(self):
        from services.scm_discovery_service import LookupRefused, gitlab_lookup_path as path
        hosts = ("gitlab.example.com",)
        for value in ("https://evil.example/monarch/portal", "https://gitlab.example.com.evil.example/a/b",
                      "https://user:pw@gitlab.example.com/a/b", "ftp://gitlab.example.com/a/b",
                      "http://169.254.169.254/latest/meta-data", "", "   ", "portal", "a/../b", "a//b",
                      "a/b%20c", "a/b?x=1", "a/%2e%2e/b", "a/" + "x" * 300):
            with self.assertRaises(LookupRefused, msg=value):
                path(value, hosts)
        with self.assertRaises(LookupRefused):
            path(f"{HOST}/a/b", ())     # a connection that names no host accepts no address


class ListRequestTestCase(unittest.TestCase):

    def test_the_project_list_is_asked_without_membership(self):
        from services.gitlab_service import GitLabService
        resp = mock.Mock()
        resp.status_code, resp.json = 200, (lambda: [{"id": 1, "path_with_namespace": "g/p", "web_url": f"{HOST}/g/p"}])
        with mock.patch("requests.sessions.Session.request", return_value=resp) as get:
            projects, truncated = GitLabService(default_url=HOST).list_project_details("glpat-x")
        self.assertEqual(len(projects), 1)
        self.assertFalse(truncated)
        call = get.call_args_list[0]
        self.assertNotIn("membership", str(call))
        self.assertEqual(call.kwargs["params"]["simple"], "true")

    def test_a_project_is_read_by_path_percent_encoded(self):
        from services.gitlab_service import GitLabService
        resp = mock.Mock()
        resp.status_code, resp.json = 200, (lambda: {"id": 7, "path_with_namespace": "monarch/portal"})
        with mock.patch("requests.sessions.Session.request", return_value=resp) as get:
            found = GitLabService(default_url=HOST).get_project_detail("glpat-x", "monarch/portal")
        self.assertEqual(found["id"], 7)
        self.assertEqual(get.call_args_list[0].args[:2], ("GET", f"{HOST}/api/v4/projects/monarch%2Fportal"))
        with mock.patch("requests.sessions.Session.request", return_value=resp) as get:
            GitLabService(default_url=HOST).get_project_detail("glpat-x", "7")
        self.assertEqual(get.call_args_list[0].args[:2], ("GET", f"{HOST}/api/v4/projects/7"))


class DiscoveryTabsTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["API_KEY"] = "disc02-token"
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
        self.admin = User(id="disc02-admin", name="Disc02 Admin", email="disc02-admin@test.com")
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

    def _get(self, query=""):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin.id
            sess["_fresh"] = True
        return self.client.get("/config/discover-projects" + query)

    def _gitlab(self, listed, hidden=()):
        fake = FakeGitLab(listed, hidden)
        self.app.config["GITLAB_SERVICE"] = fake
        return fake

    def _import(self, path, repository_id):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        portfolio = NativeProduct(name=path.split("/")[0])
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=path.replace("/", "-"), prod_type_id=portfolio.id, dedup_enabled=True)
        self.db.session.add(project)
        self.db.session.flush()
        self.db.session.add(NativeEnvironment(name="Development", product_id=project.id,
                                              source_code_management_uri=f"{HOST}/{path}",
                                              scm_repository_id=str(repository_id)))
        self.db.session.commit()

    @staticmethod
    def _panel(html, name):
        start = html.index(f'data-discovery-panel="{name}"')
        end = html.find('data-discovery-panel="', start + 10)
        return html[start:end if end > 0 else len(html)]

    # --- tabs ----------------------------------------------------------------------------------------------

    def test_new_and_imported_repositories_are_on_their_own_tabs(self):
        self._gitlab([detail(1, "contoso/new-repo"), detail(2, "contoso/old-repo"), detail(3, "contoso/another")])
        self._import("contoso/old-repo", 2)
        resp = self._get()
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:600])
        importable, imported = self._panel(html, "importable"), self._panel(html, "imported")
        self.assertIn('data-repository-id="1"', importable)
        self.assertIn('data-repository-id="3"', importable)
        self.assertNotIn('data-repository-id="2"', importable)
        self.assertIn('data-repository-id="2"', imported)
        self.assertNotIn('data-repository-id="1"', imported)
        self.assertIn("Importable (2)", html)
        self.assertIn("Already imported (1)", html)
        self.assertEqual(html.count("data-discovery-form"), 1)          # one form around both panels
        self.assertIn('data-initial-tab="importable"', html)
        self.assertIn("data-discovery-filter", html)
        self.assertIn("data-discovery-selected", html)
        # The imported repository's checkbox stays disabled, the new one's does not.
        self.assertRegex(imported, r'value="2"\s+aria-label="[^"]*"\s+disabled')
        self.assertNotRegex(importable, r'value="1"\s+aria-label="[^"]*"\s+disabled')

    def test_an_empty_importable_tab_says_everything_is_imported(self):
        self._gitlab([detail(2, "contoso/old-repo")])
        self._import("contoso/old-repo", 2)
        html = self._get().data.decode()
        self.assertIn("Importable (0)", html)
        self.assertIn("Already imported (1)", html)
        self.assertIn("Every repository this connection lists is already imported.", self._panel(html, "importable"))
        self.assertNotIn("data-discovery-nomatch", self._panel(html, "importable"))

    def test_an_empty_list_keeps_the_old_empty_state(self):
        self._gitlab([])
        html = self._get().data.decode()
        self.assertIn("No repositories found", html)
        self.assertNotIn("data-discovery-panel", html)

    def test_the_gitlab_page_says_what_the_list_contains_and_offers_the_lookup(self):
        self._gitlab([detail(1, "contoso/new-repo")])
        html = self._get().data.decode()
        self.assertIn('data-status-band="discovery-source"', html)
        self.assertIn("internal and public projects", html)
        self.assertIn("data-discovery-lookup", html)
        self.assertIn('name="lookup"', html)

    def test_the_page_speaks_turkish(self):
        import flask_babel
        self.admin.locale = "tr"
        self.db.session.commit()
        flask_babel.refresh()
        self.addCleanup(flask_babel.refresh)
        self._gitlab([detail(1, "contoso/new-repo")])
        html = self._get().data.decode()
        self.assertIn("İçe aktarılabilir (1)", html)
        self.assertIn("Zaten içe aktarılmış (0)", html)

    # --- the lookup ----------------------------------------------------------------------------------------

    def test_a_path_that_is_not_listed_is_looked_up_and_joins_the_list(self):
        fake = self._gitlab([detail(1, "contoso/new-repo")], hidden=[detail(77, "monarch/portal")])
        html = self._get("?lookup=monarch/portal").data.decode()
        self.assertEqual(fake.reads, ["monarch/portal"])
        row = self._panel(html, "importable")
        self.assertIn('data-repository-id="77"', row)
        self.assertIn("data-looked-up", row)
        self.assertIn("Looked up", row)
        self.assertRegex(row, r'name="project_ids" value="77"')
        self.assertNotIn("data-discovery-lookup-error", html)
        self.assertIn("Importable (2)", html)

    def test_an_address_on_the_connections_host_gives_the_path(self):
        fake = self._gitlab([], hidden=[detail(77, "monarch/sub/portal")])
        self._get(f"?lookup={HOST}/monarch/sub/portal.git").data.decode()
        self.assertEqual(fake.reads, ["monarch/sub/portal"])

    def test_a_foreign_host_or_a_bad_path_makes_no_request(self):
        fake = self._gitlab([detail(1, "contoso/new-repo")])
        for value in ("https://evil.example/monarch/portal", "a/../b", "portal", "http://169.254.169.254/x/y"):
            resp = self._get("?lookup=" + value)
            html = resp.data.decode()
            self.assertEqual(resp.status_code, 200)
            self.assertIn("data-discovery-lookup-error", html, value)
        self.assertEqual(fake.reads, [])

    def test_a_project_gitlab_does_not_show_names_the_role(self):
        fake = self._gitlab([detail(1, "contoso/new-repo")])
        html = self._get("?lookup=monarch/secret").data.decode()
        self.assertEqual(fake.reads, ["monarch/secret"])
        self.assertIn("data-discovery-lookup-error", html)
        self.assertIn("at least the Reporter role", html)
        self.assertIn("Importable (1)", html)

    def test_a_project_already_listed_is_not_repeated(self):
        self._gitlab([detail(1, "contoso/new-repo")])
        html = self._get("?lookup=contoso/new-repo").data.decode()
        self.assertEqual(html.count('data-repository-id="1"'), 1)
        # The row that is already listed is marked, so a long list shows where it is.
        self.assertEqual(html.count("data-looked-up"), 1)
        self.assertIn("That project is already in the list.", html)

    def test_a_looked_up_project_that_is_imported_opens_its_tab(self):
        self._gitlab([detail(1, "contoso/new-repo")], hidden=[detail(77, "monarch/portal")])
        self._import("monarch/portal", 77)
        html = self._get("?lookup=monarch/portal").data.decode()
        self.assertIn('data-initial-tab="imported"', html)
        self.assertIn('data-repository-id="77"', self._panel(html, "imported"))
        self.assertIn("Already imported (1)", html)

    def test_a_lookup_failure_is_not_written_to_the_page(self):
        fake = self._gitlab([detail(1, "contoso/new-repo")])
        fake.get_project_detail = mock.Mock(side_effect=RuntimeError("boom https://secret.internal/x"))
        resp = self._get("?lookup=monarch/portal")
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("secret.internal", html)
        self.assertNotIn("data-discovery-lookup-error", html)
        self.assertIn("contoso/new-repo", html)


if __name__ == "__main__":
    unittest.main()
