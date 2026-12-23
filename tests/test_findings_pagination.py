import re
import unittest
from datetime import date, timedelta
from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
    NativeTest, NativeFinding, NativeProjectMember,
)

class TestFindingsPagination(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        # This test module uses an isolated in-memory database; a shared
        # Redis cache could otherwise serve products from another test run.
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()

        db.create_all()

        self.admin = User(id="admin1", name="Admin User", email="admin@test.com")
        self.admin.role = "admin"
        db.session.add(self.admin)
        db.session.commit()

        self.seed_findings(65)

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def seed_findings(self, count):
        ptype = NativeProduct(name="Security Apps")
        db.session.add(ptype)
        db.session.flush()

        product = NativeProject(name="Core API", prod_type_id=ptype.id)
        db.session.add(product)
        db.session.flush()
        self.product = product

        project = NativeEngagement(product_id=product.id, name="core-api-repo")
        db.session.add(project)
        db.session.flush()

        env = NativeEnvironment(project_id=project.id, product_id=product.id, name="prod", type="ci_cd")
        db.session.add(env)
        db.session.flush()

        test = NativeTest(environment_id=env.id, scan_date=date.today())
        db.session.add(test)
        db.session.flush()

        today = date.today()
        findings = []
        for i in range(count):
            f = NativeFinding(
                test_id=test.id,
                title=f"Vulnerability Finding #{i+1}",
                severity="High" if i % 2 == 0 else "Medium",
                active=True,
                false_p=False,
                duplicate=False,
                out_of_scope=False,
                risk_accepted=False,
                priority=100 + i,
                date=today - timedelta(days=i),
                cve=f"CVE-2026-{1000+i}",
                component_name="libexample"
            )
            findings.append(f)
        db.session.add_all(findings)
        db.session.commit()

    def login_admin(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True

    def test_pagination_pages(self):
        self.login_admin()

        # Page 1
        res = self.client.get('/findings?page=1')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Showing <span class=\"fw-bold text-dark\">1\xe2\x80\x9350</span> of <span class=\"fw-bold text-dark\">65</span> findings", res.data)
        self.assertIn(b"Vulnerability Finding #65", res.data)

        # Page 2
        res = self.client.get('/findings?page=2')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Showing <span class=\"fw-bold text-dark\">51\xe2\x80\x9365</span> of <span class=\"fw-bold text-dark\">65</span> findings", res.data)
        self.assertIn(b"Vulnerability Finding #1", res.data)

    def test_sql_search_filter(self):
        self.login_admin()

        # Search for specific CVE
        res = self.client.get('/findings?q=CVE-2026-1015')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Showing <span class=\"fw-bold text-dark\">1\xe2\x80\x931</span> of <span class=\"fw-bold text-dark\">1</span> findings", res.data)
        self.assertIn(b"Vulnerability Finding #16", res.data)

    def test_my_queue_paginates_and_discloses_total(self):
        """My Queue must not silently truncate a user's assigned work."""
        db.session.add(NativeProjectMember(
            product_id=self.product.id,
            user_id=self.admin.id,
            access_level='developer',
        ))
        db.session.commit()
        self.login_admin()

        first_page = self.client.get('/my-queue?tab=all&page=1')
        self.assertEqual(first_page.status_code, 200)
        self.assertIn(b"Showing <span class=\"fw-bold text-dark\">1\xe2\x80\x9350</span> of", first_page.data)
        self.assertIn(b"findings in this queue", first_page.data)

        second_page = self.client.get('/my-queue?tab=all&page=2')
        self.assertEqual(second_page.status_code, 200)
        self.assertIn(b"Showing <span class=\"fw-bold text-dark\">51\xe2\x80\x9365</span> of", second_page.data)
        self.assertIn(b"aria-current=\"page\">2", second_page.data)

    def test_triage_queue_paginates_and_discloses_total(self):
        self.login_admin()

        first_page = self.client.get('/triage?page=1')
        self.assertEqual(first_page.status_code, 200)
        self.assertIn(b"Showing <span class=\"fw-bold text-dark\">1\xe2\x80\x9350</span> of", first_page.data)
        self.assertIn(b"findings in this triage view", first_page.data)

        second_page = self.client.get('/triage?page=2')
        self.assertEqual(second_page.status_code, 200)
        self.assertIn(b"Showing <span class=\"fw-bold text-dark\">51\xe2\x80\x9365</span> of", second_page.data)
        self.assertIn(b"aria-current=\"page\">2", second_page.data)

    def test_dashboard_surfaces_a_critical_next_action(self):
        finding = db.session.query(NativeFinding).first()
        finding.severity = 'Critical'
        db.session.commit()
        self.login_admin()

        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Now act', response.data)
        self.assertIn(b'Triage critical findings', response.data)
        self.assertIn(b'Open critical findings', response.data)

    def test_in_table_controls_land_on_the_table_not_the_top_of_the_page(self):
        """User report: every click sent the reader back to the top.

        Each of these controls navigates back to the same view, so without a
        fragment the browser puts the next render at the top of the document —
        worst of all from the pagination control, which sits at the bottom of
        a 50-row table, so the reader had to scroll all the way back down to
        the rows they just asked for.
        """
        self.login_admin()
        body = self.client.get('/findings?page=1&severity=High').data.decode()

        self.assertRegex(body, r'id="results"[^>]*scroll-mt-5',
                         'the results container must be anchorable and clear the sticky topbar')

        def links(pattern):
            return [m for m in re.findall(pattern, body)]

        # Scoped to this page's own links: the sidebar's Metrics items carry the
        # current querystring verbatim, so a looser pattern matches those too.
        pages = links(r'href="(/findings\?page=\d+[^"]*)"')
        self.assertTrue(pages, 'no pagination links rendered')
        for href in pages:
            self.assertIn('#results', href, f'pagination link lands at the top: {href}')

        for href in links(r'href="(/findings\?preset=[^"]*)"'):
            self.assertIn('#results', href, f'preset chip lands at the top: {href}')

        for href in links(r'href="(/(?:findings|triage|my-queue)\?[^"]*severity=High[^"]*)"'):
            self.assertIn('#results', href, f'tab/sort link lands at the top: {href}')

    def test_sidebar_navigation_into_the_page_still_lands_at_the_top(self):
        """Arriving at a page is not the same as re-ordering the table you are
        already reading: the sidebar link must NOT carry the fragment."""
        self.login_admin()
        body = self.client.get('/findings').data.decode()

        # NAV-01 part 2: the sidebar's Findings item is the plain Findings page (it sorts by priority itself).
        sidebar = re.findall(r'href="(/findings)"', body)
        self.assertTrue(sidebar, 'sidebar Findings link not rendered')
        for href in sidebar:
            self.assertNotIn('#results', href)


if __name__ == '__main__':
    unittest.main()
