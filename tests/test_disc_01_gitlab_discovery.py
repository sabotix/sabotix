"""DISC-01: GitLab discovery imports with GitLab's own address and the CI template's names, after a review step.

- The slug is GitLab's CI_*_SLUG rule (namespace and path), including 63 characters and non-ASCII letters.
- `list_project_details` keeps `web_url`, walks every page, says when the cap truncated the list, and raises on a
  failed page instead of returning half a list.
- A self-hosted instance's project gets its own host as SCM URI, and the manual scan's host check accepts it.
- The default names are what CI sends: v3 preflight then reports no new project and no new environment.
- Matching: an exact portfolio name wins; 'Contoso' is found for 'contoso'; several case variants make the user
  choose; a project name that lives in another portfolio blocks the import; an existing project in the same
  portfolio is extended.
- One transaction: a failure part-way writes nothing and names the row; the audit row commits with the data.
- An environment's wrong SCM URI is replaced only with the box ticked, and the audit keeps the old and new value.
- The list marks projects imported under another host as imported, matched on the path.
"""
import io
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

HOST = "https://gitlab.example.com"
TOKEN = "disc01-v3-token"


def detail(pid, path, name=None, branch="main", web_url=None):
    return {"id": pid, "path_with_namespace": path, "namespace_full_path": path.rsplit("/", 1)[0],
            "name": name or path.rsplit("/", 1)[-1], "web_url": web_url or f"{HOST}/{path}",
            "default_branch": branch}


class FakeGitLab:
    """The two calls discovery makes, with the real service's shapes."""
    DISCOVERY_MAX_PAGES = 50
    gitlab_url = HOST

    def __init__(self, projects, truncated=False):
        self.projects = {p["id"]: p for p in projects}
        self.truncated = truncated

    def list_project_details(self, token):
        return list(self.projects.values()), self.truncated

    def get_project_detail(self, token, project_id):
        return self.projects.get(int(project_id))


class SlugTestCase(unittest.TestCase):

    def test_ci_slug_rule(self):
        from services.gitlab_discovery_service import gitlab_slug, ci_identity
        self.assertEqual(ci_identity(detail(1, "contoso/recorder")),
                         {"portfolio": "contoso", "project": "contoso-recorder", "environment": "Development"})
        self.assertEqual(ci_identity(detail(2, "a/b/c")),
                         {"portfolio": "a-b", "project": "a-b-c", "environment": "Development"})
        self.assertEqual(gitlab_slug("DevOps_Team/Web.App"), "devops-team-web-app")
        # GitLab does not transliterate: each non-[a-z0-9] character becomes '-'.
        self.assertEqual(gitlab_slug("Güvenlik/Şifre"), "g-venlik--ifre")
        # 63 characters, then edge dashes go (truncation first, like Gitlab::Utils.slugify).
        self.assertEqual(gitlab_slug("a" * 62 + "-bcd"), "a" * 62)
        self.assertEqual(len(gitlab_slug("x" * 100)), 63)
        self.assertEqual(gitlab_slug("--x--"), "x")


class ListProjectDetailsTestCase(unittest.TestCase):

    def _service(self):
        from services.gitlab_service import GitLabService
        return GitLabService(default_url=HOST)

    @staticmethod
    def _resp(status, body):
        r = mock.Mock()
        r.status_code, r.json = status, (lambda: body)
        return r

    def test_keeps_web_url_and_walks_every_page(self):
        page1 = [{"id": i, "path_with_namespace": f"g/p{i}", "name": f"p{i}", "web_url": f"{HOST}/g/p{i}",
                  "default_branch": "main", "namespace": {"full_path": "g"}} for i in range(2)]
        page2 = [{"id": 9, "path_with_namespace": "g/sub/p9", "name": "p9", "web_url": f"{HOST}/g/sub/p9",
                  "namespace": {"full_path": "g/sub"}}]
        with mock.patch("requests.sessions.Session.request",
                        side_effect=[self._resp(200, page1), self._resp(200, page2)]) as get:
            projects, truncated = self._service().list_project_details("glpat-x", per_page=2)
        self.assertFalse(truncated)
        self.assertEqual([p["web_url"] for p in projects], [f"{HOST}/g/p0", f"{HOST}/g/p1", f"{HOST}/g/sub/p9"])
        self.assertEqual(projects[2]["namespace_full_path"], "g/sub")
        # INTG-03 part C2: through the connection's session (IntegrationHttp): (method, url).
        self.assertEqual(get.call_args_list[0].args[:2], ("GET", f"{HOST}/api/v4/projects"))

    def test_says_when_the_cap_truncated_the_list(self):
        full = [{"id": i, "path_with_namespace": f"g/p{i}", "web_url": f"{HOST}/g/p{i}"} for i in range(2)]
        with mock.patch("requests.sessions.Session.request", return_value=self._resp(200, full)):
            projects, truncated = self._service().list_project_details("glpat-x", per_page=2, max_pages=3)
        self.assertTrue(truncated)
        self.assertEqual(len(projects), 6)

    def test_a_failed_page_raises(self):
        with mock.patch("requests.sessions.Session.request",
                        side_effect=[self._resp(200, [{"id": 1, "path_with_namespace": "g/p"}] * 2),
                                     self._resp(502, {})]):
            with self.assertRaises(RuntimeError):
                self._service().list_project_details("glpat-x", per_page=2)


class DiscoveryImportTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["API_KEY"] = TOKEN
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
        self.admin = User(id="disc-admin", name="Disc Admin", email="disc-admin@test.com")
        self.admin.role, self.admin.locale = "admin", "en"
        self.dev = User(id="disc-dev", name="Disc Dev", email="disc-dev@test.com")
        self.dev.role, self.dev.locale = "developer", "en"
        db.session.add_all([self.admin, self.dev])
        db.session.commit()
        self.token = mock.patch("utils.auth.get_gitlab_token", return_value="glpat-test")
        self.token.start()

    def tearDown(self):
        self.token.stop()
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop("API_KEY", None)

    # --- helpers -------------------------------------------------------------------------------------------

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = user.id
            sess["_fresh"] = True

    def _gitlab(self, *projects, truncated=False):
        self.app.config["GITLAB_SERVICE"] = FakeGitLab(projects, truncated)

    def _review(self, *ids):
        self._login(self.admin)
        return self.client.post("/config/discover-projects", data={"project_ids": [str(i) for i in ids]})

    def _import(self, ids, **edits):
        """Post the review form as the screen would: defaults from a fresh plan, then the given edits."""
        from services import gitlab_discovery_service as discovery
        form = {"step": "import", "project_ids": [str(i) for i in ids]}
        fake = self.app.config["GITLAB_SERVICE"]
        for row in discovery.plan_rows(self.db.session, [fake.projects[i] for i in ids]):
            gid = row.gitlab_id
            form.update({f"portfolio_{gid}": row.portfolio_choice, f"portfolio_name_{gid}": row.portfolio_name,
                         f"project_{gid}": row.project_name, f"environment_{gid}": row.environment_name,
                         f"update_scm_{gid}": "1"})
        self.db.session.rollback()
        form.update(edits)
        self._login(self.admin)
        return self.client.post("/config/discover-projects", data=form)

    def _counts(self):
        from models.native import NativeProduct, NativeProject, NativeEnvironment
        self.db.session.expire_all()
        return tuple(self.db.session.query(m).count() for m in (NativeProduct, NativeProject, NativeEnvironment))

    def _portfolio(self, name):
        from models.native import NativeProduct
        p = NativeProduct(name=name)
        self.db.session.add(p)
        self.db.session.commit()
        return p

    def _project(self, name, portfolio):
        from models.native import NativeProject
        p = NativeProject(name=name, prod_type_id=portfolio.id, dedup_enabled=True)
        self.db.session.add(p)
        self.db.session.commit()
        return p

    # --- tests ---------------------------------------------------------------------------------------------

    def test_a_non_http_address_from_gitlab_is_refused_not_stored(self):
        """SEC-04 in the 0.7.3 train: discovery stores only an http(s) address, like every other SCM URI writer."""
        from models.native import NativeProject
        self._gitlab(detail(71, "contoso/scripted", web_url="javascript:alert(1)"))
        before = self._counts()
        resp = self._import([71])
        self.assertEqual(resp.status_code, 400, resp.data[:600])
        self.assertIsNone(NativeProject.query.filter_by(name="contoso-scripted").first())
        self.assertEqual(self._counts(), before)

    def test_self_hosted_address_is_the_scm_uri_and_manual_scan_accepts_it(self):
        from models.native import NativeEnvironment, NativeProject
        from services.manual_scan_service import resolve_scm_target
        self._gitlab(detail(41, "contoso/recorder"))
        resp = self._import([41])
        self.assertEqual(resp.status_code, 200, resp.data[:600])
        project = NativeProject.query.filter_by(name="contoso-recorder").one()
        env = NativeEnvironment.query.filter_by(product_id=project.id).one()
        self.assertEqual((env.name, env.source_code_management_uri), ("Development", f"{HOST}/contoso/recorder"))
        self.assertIsNone(env.project_id)  # no Engagement row
        target = resolve_scm_target(env, gitlab_host=HOST)
        self.assertEqual((target["host"], target["project_path"]), ("gitlab.example.com", "contoso/recorder"))
        html = resp.data.decode()
        self.assertIn("contoso-recorder", html)
        self.assertNotIn("gitlab.com", html)

    def test_default_names_are_what_v3_preflight_finds(self):
        self._gitlab(detail(42, "contoso/recorder"))
        self.assertEqual(self._import([42]).status_code, 200)
        resp = self.client.post("/api/v3/import-scan/preflight/", content_type="multipart/form-data",
                                headers={"Authorization": f"Token {TOKEN}"}, data={
                                    "product_name": "contoso", "project_name": "contoso-recorder",
                                    "environment": "Development", "scan_type": "Trivy Scan",
                                    "test_title": "Trivy", "service": "recorder", "close_old_findings": "true",
                                    "scan_scope": "vuln"})
        self.assertEqual(resp.status_code, 200, resp.get_json())
        self.assertEqual(resp.get_json()["would_create"]["project"], False)
        self.assertEqual(resp.get_json()["would_create"]["environment"], False)

    def test_exact_portfolio_wins_and_a_case_variant_is_found(self):
        from models.native import NativeProject
        exact = self._portfolio("contoso")
        self._gitlab(detail(43, "contoso/recorder"))
        self.assertEqual(self._import([43]).status_code, 200)
        self.assertEqual(NativeProject.query.filter_by(name="contoso-recorder").one().prod_type_id, exact.id)
        # Only a case variant: it is used, and the screen warns that CI sends another name.
        self._portfolio("Driftwood")
        self._gitlab(detail(44, "driftwood/etl"))
        html = self._review(44).data.decode()
        self.assertIn('selected>Driftwood</option>', html)
        self.assertIn("PRODUCT_NAME", html)

    def test_a_case_variant_of_an_existing_product_is_refused_as_a_new_one(self):
        # PRODUCT-NAME-CI-01 (uq_n_product_type_name_lower): two Products cannot differ only in letter case, so
        # "several case variants" cannot exist; a "new" Product named like an existing one is refused, naming it.
        from models.native import NativeProduct
        self._portfolio("Contoso")
        self._gitlab(detail(45, "contoso/recorder"))
        before = self._counts()
        resp = self._import([45], **{"portfolio_45": "new", "portfolio_name_45": "CONTOSO"})
        self.assertEqual(resp.status_code, 400)
        body = resp.data.decode()
        self.assertIn("already exists; select it from the list", body)
        self.assertIn("Contoso", body)
        self.assertEqual(self._counts(), before)
        self.assertEqual(NativeProduct.query.count(), 1)

    def test_same_name_in_another_portfolio_blocks_and_leaves_it_alone(self):
        from models.native import NativeProject
        other = self._portfolio("platform")
        backend = self._project("backend", other)
        self._gitlab(detail(46, "payments/backend"))
        before = self._counts()
        resp = self._import([46], project_46="backend")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("409", resp.data.decode())
        self.assertEqual(self._counts(), before)
        # The default name does not collide: a new project, the old one untouched.
        self.assertEqual(self._import([46]).status_code, 200)
        self.assertEqual(NativeProject.query.filter_by(name="payments-backend").count(), 1)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeProject, backend.id).prod_type_id, other.id)

    def test_existing_project_in_the_same_portfolio_is_extended(self):
        from models.native import NativeEnvironment, NativeProject
        contoso = self._portfolio("contoso")
        project = self._project("contoso-recorder", contoso)
        self._gitlab(detail(47, "contoso/recorder"))
        self.assertIn("Will be added to the existing project", self._review(47).data.decode())
        self.assertEqual(self._import([47]).status_code, 200)
        self.assertEqual(NativeProject.query.count(), 1)
        self.assertEqual(NativeEnvironment.query.filter_by(product_id=project.id, name="Development").count(), 1)

    def test_a_failure_part_way_writes_nothing_and_names_the_row(self):
        # Discovery creates environments through get_or_create_environment (one per project and name, migration
        # 183), so the second row fails there.
        from services import scan_stream_service
        self._gitlab(detail(48, "contoso/one"), detail(49, "contoso/two"))
        before = self._counts()
        real = scan_stream_service.get_or_create_environment
        calls = {"n": 0}

        def second_fails(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("disk full")
            return real(*args, **kwargs)
        with mock.patch.object(scan_stream_service, "get_or_create_environment", side_effect=second_fails):
            resp = self._import([48, 49])
        self.assertEqual(resp.status_code, 500)
        html = resp.data.decode()
        self.assertIn("contoso/two", html)
        self.assertEqual(html.count("the import stopped at"), 1)  # once: the flash, no inline copy
        # The cause goes to the log with a correlation ID, never to the page.
        self.assertNotIn("disk full", html)
        self.assertIn("correlation ID", html)
        self.assertEqual(self._counts(), before)

    def test_gitlab_failures_show_a_correlation_id_not_the_exception(self):
        internal = "HTTPSConnectionPool(host='gitlab.internal.corp', port=443): Max retries exceeded"
        fake = FakeGitLab([detail(57, "contoso/recorder")])
        self.app.config["GITLAB_SERVICE"] = fake
        self._login(self.admin)
        with mock.patch.object(fake, "list_project_details", side_effect=RuntimeError(internal)):
            html = self.client.get("/config/discover-projects").data.decode()
        self.assertNotIn("gitlab.internal.corp", html)
        self.assertIn("correlation ID", html)
        with mock.patch.object(fake, "get_project_detail", side_effect=RuntimeError(internal)):
            resp = self.client.post("/config/discover-projects", data={"project_ids": ["57"]},
                                    follow_redirects=True)
        self.assertNotIn("gitlab.internal.corp", resp.data.decode())
        self.assertIn("correlation ID", resp.data.decode())

    def test_a_project_gitlab_no_longer_returns_is_named(self):
        self._gitlab(detail(58, "contoso/recorder"))
        before = self._counts()
        form = {"step": "import", "project_ids": ["58", "59"], "portfolio_58": "new",
                "portfolio_name_58": "contoso", "project_58": "contoso-recorder", "environment_58": "Development"}
        self._login(self.admin)
        resp = self.client.post("/config/discover-projects", data=form)
        self.assertEqual(resp.status_code, 400)
        self.assertIn("GitLab no longer returns project id(s) 59", resp.data.decode())
        self.assertEqual(self._counts(), before)

    def test_import_and_its_audit_row_commit_together(self):
        from models.dashboard import AuditLog
        self._gitlab(detail(50, "contoso/recorder"))
        self.assertEqual(self._import([50]).status_code, 200)
        row = AuditLog.query.filter_by(action="gitlab_discovery_import").one()
        self.assertEqual(row.target_id, "50")
        self.assertIn("contoso/recorder -> contoso / contoso-recorder / Development", row.detail)
        # A failed audit write takes the data with it.
        from models.native import NativeProject
        self._gitlab(detail(51, "contoso/other"))
        with mock.patch("utils.audit.log_action", side_effect=RuntimeError("audit down")):
            resp = self._import([51])
        self.assertEqual(resp.status_code, 500)
        self.assertNotIn("audit down", resp.data.decode())
        self.assertEqual(NativeProject.query.filter_by(name="contoso-other").count(), 0)

    def test_wrong_scm_uri_is_replaced_only_when_ticked_and_audited(self):
        from models.dashboard import AuditLog
        from models.native import NativeEnvironment
        contoso = self._portfolio("contoso")
        project = self._project("contoso-recorder", contoso)
        env = NativeEnvironment(product_id=project.id, name="Development",
                                source_code_management_uri="https://gitlab.com/contoso/recorder")
        self.db.session.add(env)
        self.db.session.commit()
        self._gitlab(detail(52, "contoso/recorder"))
        html = self._review(52).data.decode()
        self.assertIn("Current SCM URI: https://gitlab.com/contoso/recorder", html)
        self.assertRegex(html, r'name="update_scm_52" value="1" checked')
        # Unticked: left alone.
        form_off = {"update_scm_52": ""}
        self.assertEqual(self._import([52], **form_off).status_code, 200)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeEnvironment, env.id).source_code_management_uri,
                         "https://gitlab.com/contoso/recorder")
        # Ticked: replaced, and the audit keeps both.
        self.assertEqual(self._import([52]).status_code, 200)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeEnvironment, env.id).source_code_management_uri,
                         f"{HOST}/contoso/recorder")
        last = AuditLog.query.filter_by(action="gitlab_discovery_import").order_by(AuditLog.id.desc()).first()
        self.assertIn(f"https://gitlab.com/contoso/recorder -> {HOST}/contoso/recorder", last.detail)

    def test_list_matches_imported_projects_on_the_path(self):
        from models.native import NativeEnvironment
        contoso = self._portfolio("Contoso")
        project = self._project("recorder", contoso)
        self.db.session.add_all([
            NativeEnvironment(product_id=project.id, name="recorder",
                              source_code_management_uri="https://gitlab.com/contoso/recorder"),
            NativeEnvironment(product_id=project.id, name="same", source_code_management_uri=f"{HOST}/contoso/same")])
        self.db.session.commit()
        self._gitlab(detail(53, "contoso/recorder"), detail(54, "contoso/same"), detail(55, "contoso/new"),
                     truncated=True)
        self._login(self.admin)
        html = self.client.get("/config/discover-projects").data.decode()
        self.assertIn("Imported (URI host differs)", html)
        self.assertRegex(html, r'value="54"\s+aria-label="[^"]*"\s+disabled')
        self.assertNotRegex(html, r'value="53"\s+aria-label="[^"]*"\s+disabled')
        self.assertIn("data-discovery-truncated", html)

    def test_only_security_configuration_roles(self):
        from models.native import NativeProject
        self._gitlab(detail(56, "contoso/recorder"))
        self._login(self.dev)
        resp = self.client.post("/config/discover-projects",
                                data={"step": "import", "project_ids": ["56"], "portfolio_56": "new",
                                      "portfolio_name_56": "contoso", "project_56": "contoso-recorder",
                                      "environment_56": "Development"})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(NativeProject.query.count(), 0)


if __name__ == "__main__":
    unittest.main()
