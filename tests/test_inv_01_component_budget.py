"""INV-01: the SQL budget of the Components pages (internal plan INV-01 section 5).

Part 1 pins the project's Components page. The number of SELECTs per load is the page's own ceiling, and it must not
grow with the data: the same requests are measured on a small and on a larger inventory (more packages, versions and
findings) and must issue the same number of statements, so a query per row (an N+1) fails here.

Counts are taken without the application cache (`CACHE=None`): the strict, repeatable upper bound. Plan target for the
project page was "at most 12 SELECTs", written before it was measured: the page's own statements are 8 (project and
portfolio in one, the exclusion policy's two settings reads, environments, current lists, row count, one page of
rows, open finding counts; `?environment_id=` adds the environment check), and the shared chrome (session user,
settings, app user, grants) adds 6 for an administrator, 14 in all. A project viewer adds the access checks of
`require_product_access` (19 on the whole project, 20 with `?environment_id=`). The ceiling below is the measured maximum, raised only with a line in the
plan saying what the page now reads. Parts 2 and 3 (search, coverage gap, CSV) add their own keys.
"""
import os
import re
import sys
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import sql_counter
from tests.inventory_match_support import DC, TRIVY, InventoryBase

#: The most SELECTs a request may issue in this file's dataset, over every user and scope measured (measured 2026-10-23:
#: administrator 14 and 14, project viewer 20 and 21 (one more than part 1: the SBOM menu asks whether the viewer holds
#: a developer grant); an empty inventory 10). Part 2, administrator / user with one grant: search 11 / 13 (a range 9 /
#: 12, a search with no hit 11 / 14 because it counts the environments with no inventory), coverage gap 8 / 11, CSV 5 / 7;
#: each includes the shared chrome (6 for an administrator).
#: INV-05: `project_components` reads the scan streams and the lists in one statement (`current_streams` replaced
#: `current_list_tests` there), so the ceiling is unchanged (re-measured 2026-10-23, within 21).
#: INV-04 (internal plan INV-04): the overview `/components/search` opens with when nothing is
#: searched. Its own statements: the exclusion settings (2), the scope's environments, their current lists, the tiles,
#: one page of rows, the page's licence findings and, when one is found, the licence policy; the shared chrome on top.
#: Measured 2026-10-23 (VM): administrator 14 (filtered 13), user with one viewer grant 16 (filtered 16).
#: INV-07 (internal plan INV-07): the project page's open finding count is part of its
#: page statement (ordered in SQL), so its own "open finding counts" SELECT is gone: `project_components` 20 (re-measured
#: 2026-10-23, VM: administrator 13 and 13, project viewer 19 and 20; an empty inventory 10), one less than before. Search,
#: coverage gap, CSV and overview are unchanged (search 11 / 13, 9 / 12, 11 / 14, coverage 8 / 11, CSV 5 / 7, overview 14 /
#: 16 and 13 / 16); the stale-stream rule adds no statement (`streams_by_freshness` is `current_streams`' one SELECT, the
#: coverage gap's two sub-selects are in its one statement).
#: INV-06 part 4 (K5): the search page offers the OS keys the viewer's lists hold (`ecosystems(session, scope)`, one
#: `SELECT DISTINCT`, only when a search is made; the overview takes them from its tiles, and the Runtimes tile is a UNION
#: ALL part of the tiles statement), so a search is one statement longer. Re-measured 2026-10-23 (VM), with OS packages, a
#: JDK and an `os` row in the lists: search 12 / 14, with a range 10 / 13, with an OS ecosystem and range 10 / 13, with no
#: hit 12 / 15 (administrator / viewer grant), so `search` is 15; coverage 8 / 11, CSV 5 / 7, overview 14 / 16 and 13 / 16
#: and `project_components` 13, 13 / 19, 20 are unchanged (the OS rows and the ecosystem choices ride in the statement
#: that counted the total).
CEILING = {'project_components': 20, 'search': 15, 'coverage': 11, 'csv': 7, 'overview': 16}


class ComponentBudgetTest(InventoryBase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.app.app_context():
            from models import NativeAppUser, User, db
            from models.native import NativeProjectMember
            user = User(id='inv01_viewer', name='inv01 viewer', email='inv01_viewer@test.com')
            user.role = 'user'
            db.session.add(user)
            db.session.add(NativeAppUser(email=user.email, first_name=user.name, last_name='',
                                         username='inv01_viewer'))
            db.session.add(NativeProjectMember(product_id=cls.project1, user_id='inv01_viewer',
                                               access_level='viewer'))
            db.session.commit()
            db.session.remove()

    def setUp(self):
        super().setUp()
        self.app.config['CACHE'] = None

    def client(self, user_id):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True
        return client

    def fill(self, packages, versions=1):
        """`packages` packages of `versions` versions in each of the two streams of environment one, one open finding
        on every third package."""
        components = [('npm', '', f'pkg-{i}', f'{v}.0.0') for i in range(packages) for v in range(1, versions + 1)]
        # INV-06: OS packages, a JDK and the distribution row ride in the same lists (the pages read them in the same
        # statements; the distribution row is the environment's OS, not a package).
        components += [('amazon:2023', '', f'os-pkg-{i}', f'{v}.0-1.amzn2023') for i in range(packages)
                       for v in range(1, versions + 1)]
        components += [('jdk', '', 'corretto', '21.0.12'), ('os', '', 'amazon', '2023')]
        self.scan(components, title='dc-report')
        self.scan(components, title='trivy-report', tool=TRIVY)
        for i in range(0, packages, 3):
            self.scanner_finding(f'CVE-2024-{1000 + i}', f'pkg-{i}', '1.0.0')

    def selects(self, user_id, **query):
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            response = self.client(user_id).get(f'/project/{self.project1}/components', query_string=query)
        self.assertEqual(response.status_code, 200)
        return len(seen)

    def measure(self):
        return {
            (user, scope): self.selects(user, **scope_query)
            for user in ('s01_admin', 'inv01_viewer')
            for scope, scope_query in (('whole', {}), ('environment', {'environment_id': self.env1}))
        }

    def test_the_project_components_page_stays_within_its_ceiling_and_does_not_grow_with_the_data(self):
        self.fill(packages=3)
        small = self.measure()
        self.fill(packages=40, versions=3)
        large = self.measure()
        worst = max(list(small.values()) + list(large.values()))
        self.assertEqual(small, large, 'the statement count grew with the data: a query per row')
        self.assertLessEqual(worst, CEILING['project_components'], f'{worst} SELECTs: {large}')

    def test_a_project_with_no_inventory_reads_no_more_than_one_with_a_list(self):
        empty = self.selects('s01_admin')
        self.assertLessEqual(empty, CEILING['project_components'], f'{empty} SELECTs')

    # -- part 2: search, coverage gap, CSV -------------------------------------------------------------------------

    def listless_scans(self, environments):
        """A recent Dependency-Check scan with no package list in each of `environments` (coverage gaps)."""
        from models.native import NativeTest
        for env in environments:
            self.db.session.add(NativeTest(environment_id=env, scan_tool_id=self.tools[DC], title='gap',
                                           scan_date=date.today()))
        self.db.session.commit()

    def more_environments(self, count):
        from models.native import NativeEnvironment
        envs = [NativeEnvironment(name=f'Extra-{self.db.session.query(NativeEnvironment).count()}-{i}',
                                  product_id=self.project1 if i % 2 else self.project2) for i in range(count)]
        self.db.session.add_all(envs)
        self.db.session.commit()
        return [e.id for e in envs]

    def installation_selects(self, user_id, path, **query):
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            response = self.client(user_id).get(path, query_string=query)
        self.assertEqual(response.status_code, 200, path)
        return len(seen)

    def measure_installation(self):
        """{(page, user): SELECTs} for the search (plain, with a range, with no hit), the gap page and the CSV."""
        pages = {
            'search': ('/components/search', {'q': 'pkg'}),
            'search_range': ('/components/search', {'q': 'pkg', 'ecosystem': 'npm', 'version': '< 2.0.0'}),
            'search_empty': ('/components/search', {'q': 'nothing-here'}),
            'search_os': ('/components/search', {'q': 'os-pkg', 'ecosystem': 'amazon:2023', 'version': '< 2.0-1'}),
            'coverage': ('/components/coverage', {}),
            'csv': ('/components/export.csv', {'q': 'pkg'}),
        }
        return {(page, user): self.installation_selects(user, path, **query)
                for page, (path, query) in pages.items() for user in ('s01_admin', 'inv01_viewer')}

    def test_the_installation_pages_stay_within_their_ceilings_and_do_not_grow_with_the_data(self):
        self.fill(packages=3)
        self.listless_scans(self.more_environments(1))
        small = self.measure_installation()
        self.fill(packages=40, versions=3)
        self.listless_scans(self.more_environments(8))
        large = self.measure_installation()
        self.assertEqual(small, large, 'the statement count grew with the data: a query per row')
        for (page, user), count in large.items():
            key = 'search' if page.startswith('search') else page
            self.assertLessEqual(count, CEILING[key], f'{page} as {user}: {count} SELECTs: {large}')

    # -- INV-04: the overview ------------------------------------------------------------------------------------------

    def licence_finding(self, package, version):
        """An open Trivy licence finding on `package` (the overview's licence column reads it, and then the policy)."""
        from models.native import NativeFinding, NativeTest
        test = NativeTest(environment_id=self.env1, scan_tool_id=self.tools[TRIVY], title='trivy-licence',
                          scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        self.db.session.add(NativeFinding(test_id=test.id, title=f'MIT license in {package}', severity='Low',
                                          active=True, date=date.today(), component_name=package,
                                          component_version=version, tags=['trivy', 'license'], license_name='MIT',
                                          hash_code=f'lic|{package}|{version}|{test.id}'))
        self.db.session.commit()

    def measure_overview(self):
        queries = {'whole': {}, 'filtered': {'eco': 'npm', 'open': '1', 'product_id': self.project1}}
        return {(name, user): self.installation_selects(user, '/components/search', **query)
                for name, query in queries.items() for user in ('s01_admin', 'inv01_viewer')}

    def test_the_overview_stays_within_its_ceiling_and_does_not_grow_with_the_data(self):
        self.fill(packages=3)
        self.licence_finding('pkg-0', '1.0.0')
        self.scan([('pypi', '', 'other', '1.0')], env=self.env2, title='dc-two')
        small = self.measure_overview()
        self.fill(packages=40, versions=3)
        self.licence_finding('pkg-3', '2.0.0')
        self.scan([('pypi', '', f'other-{i}', '1.0') for i in range(30)], env=self.env2, title='dc-two')
        large = self.measure_overview()
        self.assertEqual(small, large, 'the statement count grew with the data: a query per row')
        worst = max(large.values())
        self.assertLessEqual(worst, CEILING['overview'], f'{worst} SELECTs: {large}')

    # -- SELECTOR-STD-01 P9: the filters are `ui.scope_select` over the rows the pages already read ----------------------

    @staticmethod
    def option_values(body, name):
        select = re.search(r'<select[^>]*name="%s"[^>]*>(.*?)</select>' % name, body, re.S)
        return None if select is None else {int(v) for v in re.findall(r'<option value="(\d+)"', select.group(1))}

    def portfolio_id(self):
        from models.native import NativeProject
        return self.db.session.get(NativeProject, self.project1).prod_type_id

    def test_the_overview_filter_offers_the_projects_with_an_inventory_and_their_product(self):
        self.fill(packages=3)                       # environment one only: project two has no inventory
        for user in ('s01_admin', 'inv01_viewer'):
            body = self.client(user).get('/components/search').get_data(as_text=True)
            self.assertEqual(self.option_values(body, 'product_id'), {self.project1}, user)
            self.assertEqual(self.option_values(body, 'product_type_id'), {self.portfolio_id()}, user)
            self.assertIn('data-scope-select', body)
            self.assertNotIn('id="overviewProduct"', body)      # the hand-written pair is gone

    def test_a_project_outside_the_viewers_scope_lists_nothing_and_is_not_offered(self):
        self.fill(packages=3)
        self.scan([('npm', '', 'only-two', '1.0.0')], env=self.env2, title='dc-two')
        body = self.client('inv01_viewer').get('/components/search', query_string={'product_id': self.project2}) \
            .get_data(as_text=True)
        self.assertEqual(self.option_values(body, 'product_id'), {self.project1})
        self.assertNotIn('data-overview-row', body)
        self.assertNotIn('only-two', body)

    def test_the_project_pages_environment_filter_offers_that_projects_environments(self):
        self.fill(packages=3)
        from models.native import NativeEnvironment
        # the class's other tests add environments to both projects, so the expectation is read, not assumed
        own = {row[0] for row in self.db.session.query(NativeEnvironment.id)
               .filter(NativeEnvironment.product_id == self.project1).all()}
        self.assertIn(self.env1, own)
        for user in ('s01_admin', 'inv01_viewer'):
            body = self.client(user).get(f'/project/{self.project1}/components').get_data(as_text=True)
            self.assertEqual(self.option_values(body, 'environment_id'), own, user)
            self.assertNotIn(self.env2, self.option_values(body, 'environment_id'), user)
            self.assertIn('data-scope-select', body)
        body = self.client('s01_admin').get(f'/project/{self.project1}/components',
                                            query_string={'environment_id': self.env2}).get_data(as_text=True)
        self.assertNotIn('selected', re.search(r'<select[^>]*name="environment_id"[^>]*>(.*?)</select>', body, re.S).group(1))
