"""UX-1 (audit D1 to D6): repository discovery, list, review and result pages.

- D1: the Environment box suggests the project's own Environments and says the CI job sends the name; the value stays
  "Development" (what the CI template sends) unless an environment of that project already carries the repository's
  address.
- D2: "New product name" exists (not hidden) only for "New product…"; the Product select is required.
- D3: an error summary with anchors to the failing cards; `skip_<id>` leaves a repository out of validation and of the
  write, the rest is still one transaction; every repository left out writes nothing.
- D4: the Importable table's header has a select-all checkbox, the Already imported table's does not; the cap is said.
- D5: with no repository source the page renders an empty state that links to Integrations (no redirect).
- D6: the result page's headings, project links and wizard link.
"""
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

HOST = "https://gitlab.example.com"


def detail(pid, path, branch="main"):
    return {"id": pid, "path_with_namespace": path, "namespace_full_path": path.rsplit("/", 1)[0],
            "name": path.rsplit("/", 1)[-1], "web_url": f"{HOST}/{path}", "default_branch": branch}


class FakeGitLab:
    DISCOVERY_MAX_PAGES = 50
    gitlab_url = HOST

    def __init__(self, projects):
        self.projects = {p["id"]: p for p in projects}

    def list_project_details(self, token):
        return list(self.projects.values()), False

    def get_project_detail(self, token, project_id):
        return self.projects.get(int(project_id))


class Ux1DiscoveryTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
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
        self.admin = User(id="ux1-admin", name="Ux1 Admin", email="ux1-admin@test.com")
        self.admin.role, self.admin.locale = "admin", "en"
        db.session.add(self.admin)
        db.session.commit()
        self.token = mock.patch("utils.auth.get_gitlab_token", return_value="glpat-test")
        self.token.start()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin.id
            sess["_fresh"] = True

    def tearDown(self):
        self.token.stop()
        self.db.session.remove()
        self.ctx.pop()

    # --- helpers -------------------------------------------------------------------------------------------

    def gitlab(self, *projects):
        self.app.config["GITLAB_SERVICE"] = FakeGitLab(projects)

    def review(self, *ids):
        return self.client.post("/config/discover-projects", data={"project_ids": [str(i) for i in ids]})

    def form(self, ids, **edits):
        """The import form as the review screen posts it: defaults from a fresh plan, then the edits."""
        from services import scm_discovery_service as discovery
        data = {"step": "import", "project_ids": [str(i) for i in ids]}
        fake = self.app.config["GITLAB_SERVICE"]
        for row in discovery.plan_rows(self.db.session, [fake.projects[i] for i in ids]):
            gid = row.gitlab_id
            data.update({f"portfolio_{gid}": row.portfolio_choice, f"portfolio_name_{gid}": row.portfolio_name,
                         f"project_{gid}": row.project_name, f"environment_{gid}": row.environment_name,
                         f"update_scm_{gid}": "1"})
        self.db.session.rollback()
        data.update(edits)
        return data

    def counts(self):
        from models.native import NativeProduct, NativeProject, NativeEnvironment
        self.db.session.expire_all()
        return tuple(self.db.session.query(m).count() for m in (NativeProduct, NativeProject, NativeEnvironment))

    def project_with_environments(self, product, project, environments):
        """`environments` is [(name, address or None)]; returns the NativeProject."""
        from models.native import NativeProduct, NativeProject, NativeEnvironment
        owner = NativeProduct(name=product)
        self.db.session.add(owner)
        self.db.session.flush()
        proj = NativeProject(name=project, prod_type_id=owner.id)
        self.db.session.add(proj)
        self.db.session.flush()
        for name, address in environments:
            self.db.session.add(NativeEnvironment(name=name, product_id=proj.id, source_code_management_uri=address))
        self.db.session.commit()
        return proj

    @staticmethod
    def environment_input(html, rid):
        return re.search(rf'<input[^>]*id="environment_{rid}"[^>]*>', html).group(0)

    # --- D1 ------------------------------------------------------------------------------------------------

    def test_d1_environment_box_suggests_the_projects_environments_and_keeps_the_ci_default(self):
        self.gitlab(detail(3, "devsecops/payment-api"))
        self.project_with_environments("devsecops", "devsecops-payment-api",
                                       [("Production", None), ("Staging", f"{HOST}/other/repo")])
        html = self.review(3).data.decode()
        box = self.environment_input(html, 3)
        self.assertIn('value="Development"', box, "the CI template's name stays the default")
        self.assertIn('list="environment-choices-1"', box)
        options = re.findall(r'<option value="([^"]*)"></option>',
                             re.search(r'<datalist[^>]*data-environment-choices>(.*?)</datalist>', html, re.S).group(1))
        self.assertEqual(options, ["Production", "Staging", "Development"])
        self.assertIn("The CI job sends this name; a different name here needs the same change in the job.", html)

    def test_d1_a_project_without_environments_still_offers_development(self):
        self.gitlab(detail(4, "devsecops/new-api"))
        html = self.review(4).data.decode()
        options = re.findall(r'<option value="([^"]*)"></option>',
                             re.search(r'<datalist[^>]*data-environment-choices>(.*?)</datalist>', html, re.S).group(1))
        self.assertEqual(options, ["Development"])
        self.assertIn('value="Development"', self.environment_input(html, 4))

    def test_d1_the_environment_that_carries_the_repository_address_is_preselected(self):
        self.gitlab(detail(5, "devsecops/payment-api"))
        self.project_with_environments("devsecops", "devsecops-payment-api",
                                       [("Production", f"{HOST}/devsecops/payment-api"), ("Staging", None)])
        html = self.review(5).data.decode()
        self.assertIn('value="Production"', self.environment_input(html, 5))
        self.assertIn("Environment exists", html)

    # --- D2 ------------------------------------------------------------------------------------------------

    def test_d2_new_product_name_is_hidden_unless_new_product_is_chosen_and_the_choice_is_required(self):
        self.gitlab(detail(6, "devsecops/alpha"), detail(7, "contoso/beta"))
        self.project_with_environments("contoso", "contoso-other", [])
        html = self.review(6, 7).data.decode()
        select = re.search(r'<select[^>]*id="portfolio_7"[^>]*>', html).group(0)
        self.assertIn(" required", select)
        # Row 6 has no matching product: "New product…" is chosen and the name box is shown and required.
        box6 = re.search(r'<div data-new-portfolio-box ([^>]*)>(.*?)</div>', html.split('id="portfolio_6"')[1], re.S)
        self.assertNotIn("hidden", box6.group(1))
        self.assertIn("required", box6.group(2))
        # Row 7 matches the existing product: the box is hidden and not required.
        box7 = re.search(r'<div data-new-portfolio-box ([^>]*)>(.*?)</div>', html.split('id="portfolio_7"')[1], re.S)
        self.assertIn("hidden", box7.group(1))
        self.assertNotIn("required", box7.group(2))
        self.assertIn("New product…", html)
        self.assertNotIn("Name for a new product", html)

    # --- D3 ------------------------------------------------------------------------------------------------

    def test_d3_a_failing_row_gets_a_summary_with_an_anchor_and_blocks_the_batch(self):
        self.gitlab(detail(10, "devsecops/good"), detail(11, "devsecops/bad"))
        data = self.form([10, 11], **{"project_11": ""})
        resp = self.client.post("/config/discover-projects", data=data)
        self.assertEqual(resp.status_code, 400)
        html = resp.data.decode()
        self.assertIn("data-error-summary", html)
        self.assertIn("1 repository needs a change before the import can run:", html)
        self.assertIn('href="#discovery-row-2"', html)
        self.assertNotIn('href="#discovery-row-1"', html)
        self.assertIn('id="discovery-row-2"', html)
        self.assertIn("devsecops/bad", re.search(r'<ul class="mb-1.*?</ul>', html, re.S).group(0))
        self.assertEqual(self.counts(), (0, 0, 0), "nothing is written when a row fails")

    def test_d3_a_repository_left_out_does_not_block_and_is_not_written(self):
        self.gitlab(detail(10, "devsecops/good"), detail(11, "devsecops/bad"))
        data = self.form([10, 11], **{"project_11": "", "skip_11": "1"})
        resp = self.client.post("/config/discover-projects", data=data)
        self.assertEqual(resp.status_code, 200, resp.data.decode()[:600])
        self.assertEqual(self.counts(), (1, 1, 1))
        html = resp.data.decode()
        self.assertIn("devsecops/good", html)
        self.assertNotIn("devsecops/bad", html)
        from models.native import NativeProject
        self.assertEqual([p.name for p in self.db.session.query(NativeProject).all()], ["devsecops-good"])

    def test_d3_a_left_out_row_does_not_collide_with_a_chosen_one(self):
        self.gitlab(detail(10, "devsecops/one"), detail(11, "devsecops/two"))
        data = self.form([10, 11], **{"project_11": "devsecops-one", "skip_11": "1"})
        resp = self.client.post("/config/discover-projects", data=data)
        self.assertEqual(resp.status_code, 200, resp.data.decode()[:600])
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_d3_every_repository_left_out_writes_nothing(self):
        self.gitlab(detail(10, "devsecops/good"))
        data = self.form([10], **{"skip_10": "1"})
        resp = self.client.post("/config/discover-projects", data=data)
        self.assertEqual(resp.status_code, 400)
        self.assertIn("every repository is left out of this import", resp.data.decode())
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_d3_the_review_page_carries_a_leave_out_control_per_row(self):
        self.gitlab(detail(10, "devsecops/good"), detail(11, "devsecops/other"))
        html = self.review(10, 11).data.decode()
        self.assertEqual(len(re.findall(r'name="skip_1[01]"', html)), 2)
        self.assertIn("Leave this repository out of this import", html)
        self.assertNotIn("data-error-summary", html, "a clean review has no error summary")

    # --- D4 ------------------------------------------------------------------------------------------------

    def test_d4_the_importable_table_has_a_select_all_header_and_the_imported_one_does_not(self):
        self.gitlab(detail(20, "devsecops/fresh"), detail(21, "devsecops/done"))
        self.project_with_environments("devsecops", "devsecops-done", [("Development", f"{HOST}/devsecops/done")])
        html = self.client.get("/config/discover-projects").data.decode()
        importable = html.split('data-discovery-panel="importable"')[1].split('data-discovery-panel="imported"')[0]
        imported = html.split('data-discovery-panel="imported"')[1]
        self.assertEqual(importable.count("data-discovery-select-all"), 1)
        self.assertNotIn("data-discovery-select-all", imported)
        self.assertIn("Select all repositories shown", importable)
        self.assertIn("Selection is capped at 100 repositories at a time.", html)
        self.assertIn("data-discovery-cap-note", html)

    # --- D5 ------------------------------------------------------------------------------------------------

    def test_d5_no_repository_source_renders_an_empty_state_with_a_link_to_integrations(self):
        self.app.config["GITLAB_SERVICE"] = None
        resp = self.client.get("/config/discover-projects")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode()
        self.assertIn("data-discovery-no-source", html)
        self.assertIn("No repository source yet", html)
        self.assertRegex(html, r'href="/config/integrations/"[^>]*>\s*Open Integrations')
        self.assertNotIn("data-discovery-form", html, "no list form without a source")

    def test_d5_an_unconfigured_legacy_gitlab_does_the_same(self):
        from services.gitlab_service import GitLabService
        service = mock.MagicMock(spec=GitLabService)
        service.is_configured.return_value = False
        self.app.config["GITLAB_SERVICE"] = service
        resp = self.client.get("/config/discover-projects")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("No repository source yet", resp.data.decode())

    # --- D6 ------------------------------------------------------------------------------------------------

    def test_d6_the_result_page_names_its_columns_links_the_projects_and_the_wizard(self):
        self.gitlab(detail(30, "devsecops/shipped"))
        resp = self.client.post("/config/discover-projects", data=self.form([30]))
        self.assertEqual(resp.status_code, 200, resp.data.decode()[:600])
        html = resp.data.decode()
        head = re.search(r"<thead>.*?</thead>", html, re.S).group(0)
        for heading in ("Product", "Project", "Environment"):
            self.assertIn(f">{heading}</span>", head)
        self.assertNotIn("CI product_name", html)
        self.assertIn("Sent by the CI job as product_name", head)
        from models.native import NativeProject
        project = self.db.session.query(NativeProject).filter_by(name="devsecops-shipped").one()
        self.assertIn(f'href="/config/products/{project.id}/environments"', html)
        self.assertIn("data-result-wizard-link", html)
        self.assertIn("Open the CI integration wizard", html)
        self.assertIn("Back to Projects", html)


if __name__ == "__main__":
    unittest.main()
