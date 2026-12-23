"""MET-01: the scope must reach the numbers, not just the page.

MET-00 measured the defect end to end: an admin and a non-admin saw *identical numbers*
on 18 of 18 comparable routes, and selecting a project left triage, exploitable and
coverage showing organisation-wide figures under a filtered heading. A unit test of the
scope object cannot catch that -- the object was never the problem. These tests drive the
real routes against a real database and assert on the rendered numbers.

Two projects in two portfolios, with findings only in the first. A user granted access to
the second must not be able to see the first one's findings anywhere on the page.
"""

from tests import pg_support
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["FLASK_SECRET_KEY"] = "test-secret"

from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeFinding,
    NativeScanTool, NativeProjectMember,
)


class MetricsScopeAppliedTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        self.admin = User(id="scope-admin", name="Scope Admin", email="admin@scope.test")
        self.admin.role = "admin"
        self.viewer = User(id="scope-viewer", name="Scope Viewer", email="viewer@scope.test")
        self.viewer.role = "user"
        self.stranger = User(id="scope-stranger", name="No Grants", email="none@scope.test")
        self.stranger.role = "user"
        db.session.add_all([self.admin, self.viewer, self.stranger])

        self.portfolio_a = NativeProduct(name="portfolio-alpha")
        self.portfolio_b = NativeProduct(name="portfolio-beta")
        db.session.add_all([self.portfolio_a, self.portfolio_b])
        db.session.flush()

        self.project_loud = NativeProject(name="loud-service", prod_type_id=self.portfolio_a.id)
        self.project_quiet = NativeProject(name="quiet-service", prod_type_id=self.portfolio_b.id)
        db.session.add_all([self.project_loud, self.project_quiet])
        db.session.flush()

        self.env_loud = NativeEnvironment(name="Production", product_id=self.project_loud.id)
        self.env_quiet = NativeEnvironment(name="Production", product_id=self.project_quiet.id)
        db.session.add_all([self.env_loud, self.env_quiet])
        db.session.flush()

        tool = NativeScanTool(name="Scope Test Scanner", static_tool=True)
        db.session.add(tool)
        db.session.flush()

        self.test_loud = NativeTest(environment_id=self.env_loud.id, scan_tool_id=tool.id,
                                    title="loud scan")
        self.test_quiet = NativeTest(environment_id=self.env_quiet.id, scan_tool_id=tool.id,
                                     title="quiet scan")
        db.session.add_all([self.test_loud, self.test_quiet])
        db.session.flush()

        today = date.today()
        # 12 unverified (untriaged) findings in the loud project, 1 in the quiet one.
        for i in range(12):
            db.session.add(NativeFinding(
                test_id=self.test_loud.id, title=f"loud finding {i}", severity="High",
                active=True, verified=False, false_p=False, duplicate=False,
                out_of_scope=False, risk_accepted=False, date=today - timedelta(days=i),
                description="scope fixture"))
        db.session.add(NativeFinding(
            test_id=self.test_quiet.id, title="quiet finding", severity="High",
            active=True, verified=False, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, date=today,
            description="scope fixture"))

        # The viewer is granted the quiet project only.
        db.session.add(NativeProjectMember(
            product_id=self.project_quiet.id, user_id=self.viewer.id, access_level="viewer"))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        if hasattr(self, 'app') and 'sqlalchemy' in self.app.extensions:
            self.app.extensions['sqlalchemy'].engine.dispose()
        self.ctx.pop()

    def login_as(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    @staticmethod
    def _kpi(html, label):
        """A kpi_strip cell's number, read from the rendered page."""
        text = html.decode("utf-8", "replace") if isinstance(html, bytes) else html
        m = re.search(r'<div class="u text-muted" style="font-size: 10px;">' + re.escape(label)
                      + r'</div>\s*<div class="m"[^>]*>\s*([\d,]+)\s*</div>', text)
        if not m:
            raise AssertionError(f"the {label} cell is not on this page")
        return int(m.group(1).replace(",", ""))

    def triage_backlog(self, html):
        """Operations page (MCON-04): the queue strip's triage count."""
        return self._kpi(html, "Awaiting triage")

    def open_findings(self, html):
        """Posture page (MCON-02): the headline open count."""
        return self._kpi(html, "Open findings")


class TestScopeNarrowsTheNumbers(MetricsScopeAppliedTestCase):

    def test_admin_sees_both_projects(self):
        """The control case: without a selection the admin view spans the organisation."""
        self.login_as(self.admin)
        response = self.client.get('/metrics/operations')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'loud-service', response.data)
        self.assertIn(b'quiet-service', response.data)

    def test_selecting_a_project_narrows_the_triage_backlog(self):
        """Previously this card ignored the selection and stayed organisation-wide.

        13 unverified findings exist, 12 of them in the loud project. Selecting the quiet
        project must leave 1, not 13.
        """
        self.login_as(self.admin)
        everything = self.client.get('/metrics/operations')
        only_quiet = self.client.get(f'/metrics/operations?product_id={self.project_quiet.id}')
        self.assertEqual(only_quiet.status_code, 200)
        self.assertEqual(self.triage_backlog(everything.data), 13)
        self.assertEqual(self.triage_backlog(only_quiet.data), 1)

    def test_selecting_a_portfolio_narrows_the_triage_backlog(self):
        """A portfolio selection names projects the scope object cannot enumerate itself.

        `?product_type_id=` carries a portfolio id; the projects under it are resolved while
        filtering the product list. If the finding queries took their ids from the scope
        object alone they would stay organisation-wide for every portfolio selection.
        """
        self.login_as(self.admin)
        beta_only = self.client.get(f'/metrics/operations?product_type_id={self.portfolio_b.id}')
        self.assertEqual(beta_only.status_code, 200)
        self.assertEqual(self.triage_backlog(beta_only.data), 1)

        alpha_only = self.client.get(f'/metrics/operations?product_type_id={self.portfolio_a.id}')
        self.assertEqual(self.triage_backlog(alpha_only.data), 12)

    def test_an_empty_project_is_not_the_global_view(self):
        """MET-00's sharpest case: a project with no findings must not show everything."""
        self.login_as(self.admin)
        empty_project = NativeProject(name="empty-service", prod_type_id=self.portfolio_b.id)
        db.session.add(empty_project)
        db.session.commit()
        response = self.client.get(f'/metrics/operations?product_id={empty_project.id}')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.triage_backlog(response.data), 0)


class TestAuthorizationReachesTheData(MetricsScopeAppliedTestCase):

    def test_a_granted_user_does_not_see_another_projects_findings(self):
        self.login_as(self.viewer)
        response = self.client.get('/metrics/posture')
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b'loud-service', response.data)

    def test_a_user_with_no_grants_gets_a_page_not_the_organisation(self):
        """"No access" must render an empty view, never the global one."""
        self.login_as(self.stranger)
        response = self.client.get('/metrics/posture')
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b'loud-service', response.data)
        self.assertNotIn(b'quiet-service', response.data)

    def test_selecting_a_project_outside_the_grant_is_not_found(self):
        """Refused, not silently widened back to the global view."""
        self.login_as(self.viewer)
        response = self.client.get(f'/metrics/posture?product_id={self.project_loud.id}')
        self.assertEqual(response.status_code, 404)

    def test_the_admin_can_select_the_same_project(self):
        """Proves the 404 above is about the grant, not about a broken id."""
        self.login_as(self.admin)
        response = self.client.get(f'/metrics/posture?product_id={self.project_loud.id}')
        self.assertEqual(response.status_code, 200)


class TestParameterValidationAtTheRoute(MetricsScopeAppliedTestCase):

    def test_unparseable_period_is_rejected_instead_of_defaulting(self):
        self.login_as(self.admin)
        self.assertEqual(self.client.get('/metrics/flow?days=forever').status_code, 400)

    def test_unbounded_period_is_rejected(self):
        self.login_as(self.admin)
        self.assertEqual(self.client.get('/metrics/flow?days=99999').status_code, 400)

    def test_unknown_severity_is_rejected_rather_than_ignored(self):
        self.login_as(self.admin)
        self.assertEqual(
            self.client.get('/metrics/posture?severity=Catastrophic').status_code, 400)

    def test_contradictory_repeated_selection_is_rejected(self):
        self.login_as(self.admin)
        response = self.client.get(
            f'/metrics/posture?product_id={self.project_loud.id}'
            f'&product_id={self.project_quiet.id}')
        self.assertEqual(response.status_code, 400)

    def test_legacy_bookmarks_still_work(self):
        """An old tab URL lands on the page that answers its question, scope kept.

        `product_type_id` and `product_id` survive. `days` does not: Posture is a snapshot and
        has no range (MCON-05). The old `type` name is dropped (ALIAS-CLEANUP-01).
        """
        self.login_as(self.admin)
        response = self.client.get(
            f'/metrics/executive?product_type_id={self.portfolio_a.id}&type=portfolio-alpha'
            f'&product_id={self.project_loud.id}&days=7')
        self.assertEqual(response.status_code, 302)
        location = response.headers['Location']
        self.assertTrue(location.startswith('/metrics/posture?'), location)
        self.assertIn(f'product_type_id={self.portfolio_a.id}', location)
        self.assertNotIn('type=portfolio', location)
        self.assertIn(f'product_id={self.project_loud.id}', location)
        self.assertNotIn('days=', location)
        self.assertEqual(self.client.get(location).status_code, 200)

    def test_an_old_tab_url_with_only_the_old_type_name_drops_it(self):
        """ALIAS-CLEANUP-01: the name is not turned into an id any more; the redirect carries no Product."""
        self.login_as(self.admin)
        response = self.client.get('/metrics/executive?type=portfolio-alpha')
        self.assertEqual(response.status_code, 302)
        location = response.headers['Location']
        self.assertNotIn('type=', location)
        self.assertNotIn('product_type_id', location)


class TestFilterDropdownsAndEnvironmentScope(MetricsScopeAppliedTestCase):

    def test_project_dropdown_does_not_collapse_when_project_is_selected(self):
        """Selecting product_id=X must keep other authorized projects in the dropdown."""
        self.login_as(self.admin)
        response = self.client.get(f'/metrics/posture?product_id={self.project_quiet.id}')
        self.assertEqual(response.status_code, 200)
        html = response.data.decode('utf-8')
        # Both projects must be available as options
        # the Project select is `ui.scope_select`: the option carries `data-` attributes before `selected`
        self.assertRegex(html, r'<option value="%s"[^>]*\sselected' % self.project_quiet.id)
        self.assertIn(f'value="{self.project_loud.id}"', html)

    def test_restricted_user_dropdown_only_contains_authorized_options(self):
        """Viewer granted only quiet-service should not see loud-service or portfolio-alpha in dropdowns."""
        self.login_as(self.viewer)
        response = self.client.get('/metrics/posture')
        self.assertEqual(response.status_code, 200)
        html = response.data.decode('utf-8')
        self.assertIn(f'value="{self.project_quiet.id}"', html)
        self.assertNotIn(f'value="{self.project_loud.id}"', html)
        self.assertIn('portfolio-beta', html)
        self.assertNotIn('portfolio-alpha', html)

    def test_environment_dropdown_rendered_when_project_selected(self):
        """Selecting a project populates the environment filter dropdown."""
        self.login_as(self.admin)
        response = self.client.get(f'/metrics/posture?product_id={self.project_loud.id}')
        self.assertEqual(response.status_code, 200)
        html = response.data.decode('utf-8')
        self.assertIn('name="environment_id"', html)
        self.assertIn(f'value="{self.env_loud.id}"', html)

    def test_environment_scope_narrows_findings(self):
        """Filtering by environment_id narrows the findings."""
        self.login_as(self.admin)
        # Create a second environment under project_loud with no findings
        staging_env = NativeEnvironment(name="Staging", product_id=self.project_loud.id)
        db.session.add(staging_env)
        db.session.commit()

        # All findings in project_loud are under env_loud (Production)
        resp_prod = self.client.get(
            f'/metrics/posture?product_id={self.project_loud.id}&environment_id={self.env_loud.id}')
        self.assertEqual(resp_prod.status_code, 200)
        self.assertEqual(self.open_findings(resp_prod.data), 12)

        resp_stage = self.client.get(
            f'/metrics/posture?product_id={self.project_loud.id}&environment_id={staging_env.id}')
        self.assertEqual(resp_stage.status_code, 200)
        self.assertEqual(self.open_findings(resp_stage.data), 0)


class TestProductFilterById(MetricsScopeAppliedTestCase):
    """SELECTOR-STD-01 P8: the Product filter posts `product_type_id`; the old `type=` name is no longer read (ALIAS-CLEANUP-01)."""

    def test_selecting_a_product_by_id_narrows_the_triage_backlog(self):
        self.login_as(self.admin)
        beta = self.client.get(f'/metrics/operations?product_type_id={self.portfolio_b.id}')
        alpha = self.client.get(f'/metrics/operations?product_type_id={self.portfolio_a.id}')
        self.assertEqual((beta.status_code, alpha.status_code), (200, 200))
        self.assertEqual(self.triage_backlog(beta.data), 1)
        self.assertEqual(self.triage_backlog(alpha.data), 12)

    def test_the_old_name_parameter_is_ignored(self):
        """`type=<name>` no longer narrows: the page is the unfiltered one, even for a name that is no Product."""
        self.login_as(self.admin)
        unfiltered = self.triage_backlog(self.client.get('/metrics/operations').data)
        for name in ('portfolio-alpha', 'portfolio-beta', 'no-such-product'):
            with self.subTest(name=name):
                response = self.client.get(f'/metrics/operations?type={name}')
                self.assertEqual(response.status_code, 200)
                self.assertEqual(self.triage_backlog(response.data), unfiltered)

    def test_the_control_posts_the_id_and_shows_the_choice(self):
        self.login_as(self.admin)
        html = self.client.get(f'/metrics/posture?product_type_id={self.portfolio_b.id}').data.decode('utf-8')
        self.assertIn('name="product_type_id"', html)
        self.assertNotIn('name="type"', html)
        self.assertIn(f'<option value="{self.portfolio_b.id}" selected>portfolio-beta</option>', html)
        self.assertIn(f'<option value="{self.portfolio_a.id}">portfolio-alpha</option>', html)

    def test_the_old_name_selects_nothing_in_the_control(self):
        self.login_as(self.admin)
        html = self.client.get('/metrics/posture?type=portfolio-beta').data.decode('utf-8')
        self.assertNotIn(f'<option value="{self.portfolio_b.id}" selected>', html)

    def test_the_sidebar_links_carry_the_id_form_only(self):
        self.login_as(self.admin)
        html = self.client.get(f'/metrics/posture?product_type_id={self.portfolio_a.id}').data.decode('utf-8')
        self.assertIn(f'/metrics/flow?product_type_id={self.portfolio_a.id}', html)
        self.assertNotIn('/metrics/flow?type=', html)
        # The old name selects nothing, so the links carry no Product either.
        html = self.client.get('/metrics/posture?type=portfolio-alpha').data.decode('utf-8')
        self.assertNotIn('/metrics/flow?type=', html)
        self.assertNotIn('/metrics/flow?product_type_id=', html)

    def test_a_product_the_person_cannot_see_is_not_found(self):
        self.login_as(self.viewer)
        self.assertEqual(self.client.get(f'/metrics/posture?product_type_id={self.portfolio_a.id}').status_code, 404)
        self.assertEqual(self.client.get(f'/metrics/posture?product_type_id={self.portfolio_b.id}').status_code, 200)
        self.assertEqual(self.client.get('/metrics/posture?product_type_id=999999').status_code, 404)

    def test_a_project_of_another_product_is_rejected(self):
        self.login_as(self.admin)
        response = self.client.get(
            f'/metrics/posture?product_type_id={self.portfolio_b.id}&product_id={self.project_loud.id}')
        self.assertEqual(response.status_code, 400)
        ok = self.client.get(
            f'/metrics/posture?product_type_id={self.portfolio_a.id}&product_id={self.project_loud.id}')
        self.assertEqual(ok.status_code, 200)

    def test_a_malformed_id_is_a_bad_request(self):
        self.login_as(self.admin)
        self.assertEqual(self.client.get('/metrics/posture?product_type_id=abc').status_code, 400)


if __name__ == "__main__":
    unittest.main()

