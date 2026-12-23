"""INV-04: the overview the installation-wide Components page opens with (`component_inventory_service.overview`,
`routes/components.component_search` without a search). Plan: internal plan INV-04.

Run with `vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_04_components_overview.py
tests/test_inv_01_component_budget.py tests/test_inv_01_component_search.py -q -n 2`.

- one row per (ecosystem, package key) of the current lists (each stream's newest), with the versions in use sorted,
  the Projects and Environments that hold it and the deterministic display name (`min(name)`);
- open findings: `_robust_active_filter` findings matched by the package key at a version the environment holds, each
  counted once, the highest severity shown; `sql_finding_key` gives `component_key`'s answers;
- order (open findings, then Projects, then name), filters (ecosystem, Product, Project, only open), SQL paging;
- the licence column from LIC-01's licence findings, with the policy's verdict when there is a policy;
- scope: a viewer never sees a package that exists only in a project outside their grant, in the rows, the tiles or
  the counts; a user with no grant sees nothing;
- the page: the overview without a search, the search unchanged with one, filters kept in the paging links, a row
  leading to the search for its package.
"""
import os
import re
import sys
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import DC, TRIVY
from tests.lic_support import ADMIN, GRANTED, PLAIN, LicBase


class OverviewBase(LicBase):

    def overview(self, project_ids=None, **kwargs):
        from services.component_inventory_service import overview
        return overview(self.db.session, project_ids=project_ids, **kwargs)

    def by_package(self, result):
        return {(row['ecosystem'], row['package']): row for row in result['rows']}

    def seed(self):
        """project one: env1 (two streams) and a second environment; project two: env2.

        - npm `left-pad` 1.1.0 in env1 (both streams) and 1.3.0 in the second environment; 1.1.0 in env2 too;
        - pypi `foo-bar` (spelled `Foo_Bar` in the list) 2.0 in env1 only;
        - maven `org.apache:log4j-core` 2.14.1 in env2 only (project two)."""
        self.second = self.environment('Second', self.project1)
        self.scan([('npm', '', 'left-pad', '1.1.0'), ('pypi', '', 'Foo_Bar', '2.0')], env=self.env1, title='dc')
        self.scan([('npm', '', 'left-pad', '1.1.0')], env=self.env1, title='trivy', tool=TRIVY)
        self.scan([('npm', '', 'left-pad', '1.3.0')], env=self.second, title='dc')
        self.scan([('npm', '', 'left-pad', '1.1.0'), ('maven', 'org.apache', 'log4j-core', '2.14.1')],
                  env=self.env2, title='dc')


class OverviewServiceTest(OverviewBase):

    def test_the_sql_key_gives_the_answers_of_component_key(self):
        from sqlalchemy import literal, select
        from services.component_inventory_service import sql_finding_key
        from services.scan_component_service import component_key
        names = ['Foo_Bar', ' foo.bar ', 'googleapis-common-protos[grpc]', 'PyJWT [crypto]', 'Django', '@Scope/Name',
                 'org.apache:Log4j-Core', 'Newtonsoft.Json', 'a__b--c..d']
        for eco in ('pypi', 'npm', 'maven', 'nuget'):
            for name in names:
                sql = self.db.session.execute(select(sql_finding_key(literal(eco), literal(name)))).scalar()
                self.assertEqual(sql, component_key(eco, name), (eco, name))

    def test_one_row_per_package_with_its_versions_projects_and_environments(self):
        self.seed()
        rows = self.by_package(self.overview())
        self.assertEqual(set(rows), {('npm', 'left-pad'), ('pypi', 'foo-bar'), ('maven', 'org.apache:log4j-core')})
        pad = rows[('npm', 'left-pad')]
        self.assertEqual((pad['versions'], pad['projects'], pad['environments']), (['1.1.0', '1.3.0'], 2, 3))
        self.assertEqual(rows[('pypi', 'foo-bar')]['name'], 'Foo_Bar')

    def test_versions_sort_naturally(self):
        self.scan([('npm', '', 'multi', v) for v in ('1.10.0', '1.9.0', '1.2.0', '10.0.0')], env=self.env1)
        row = self.by_package(self.overview())[('npm', 'multi')]
        self.assertEqual(row['versions'], ['1.2.0', '1.9.0', '1.10.0', '10.0.0'])

    def test_only_the_newest_list_of_a_stream_is_read(self):
        self.scan([('npm', '', 'gone', '1.0.0')], env=self.env1, title='dc', scan_date=date.today() - timedelta(days=3))
        self.scan([('npm', '', 'kept', '1.0.0')], env=self.env1, title='dc')
        self.assertEqual(set(self.by_package(self.overview())), {('npm', 'kept')})

    def test_open_findings_are_counted_once_matched_by_key_and_version_with_the_highest_severity(self):
        self.seed()
        self.scanner_finding('CVE-2024-1', 'left-pad', '1.1.0', env=self.env1, severity='Medium')
        self.scanner_finding('CVE-2024-2', 'Left-Pad', '1.1.0', env=self.env2, severity='Critical')
        self.scanner_finding('CVE-2024-3', 'left-pad', '9.9.9', env=self.env1)                # a version not held
        self.scanner_finding('CVE-2024-4', 'left-pad', '1.1.0', env=self.env1, false_p=True)   # not open
        self.scanner_finding('CVE-2024-5', 'foo.bar', '2.0', env=self.env1, severity='Low')     # PEP 503 key
        rows = self.by_package(self.overview())
        pad = rows[('npm', 'left-pad')]
        self.assertEqual((pad['open_findings'], pad['top_severity']), (2, 'Critical'))  # env1 has two lists: still 1
        self.assertEqual((rows[('pypi', 'foo-bar')]['open_findings'], rows[('pypi', 'foo-bar')]['top_severity']),
                         (1, 'Low'))
        log4j = rows[('maven', 'org.apache:log4j-core')]
        self.assertEqual((log4j['open_findings'], log4j['top_severity']), (0, None))

    def test_the_order_is_open_findings_then_projects_then_name(self):
        self.scan([('npm', '', 'zeta', '1.0.0'), ('npm', '', 'alpha', '1.0.0'), ('npm', '', 'beta', '1.0.0'),
                   ('npm', '', 'shared', '1.0.0')], env=self.env1)
        self.scan([('npm', '', 'shared', '1.0.0')], env=self.env2)
        self.scanner_finding('CVE-2024-9', 'zeta', '1.0.0', env=self.env1)
        names = [row['package'] for row in self.overview()['rows']]
        self.assertEqual(names, ['zeta', 'shared', 'alpha', 'beta'])

    def test_the_filters_narrow_the_table_and_the_tiles_follow_the_product_and_project(self):
        self.seed()
        self.scanner_finding('CVE-2024-1', 'left-pad', '1.1.0', env=self.env1)
        whole = self.overview()
        self.assertEqual(whole['tiles']['packages'], 3)
        self.assertEqual(whole['tiles']['packages_with_open'], 1)
        self.assertEqual(dict(whole['tiles']['ecosystems']), {'npm': 1, 'pypi': 1, 'maven': 1})
        self.assertEqual((whole['tiles']['environments_with'], whole['total']), (3, 3))

        npm = self.overview(ecosystem='npm')
        self.assertEqual(([r['package'] for r in npm['rows']], npm['total'], npm['tiles']['packages']),
                         (['left-pad'], 1, 3))
        only_open = self.overview(open_only=True)
        self.assertEqual(([r['package'] for r in only_open['rows']], only_open['total']), (['left-pad'], 1))

        two = self.overview(project_id=self.project2)
        self.assertEqual(set(self.by_package(two)), {('npm', 'left-pad'), ('maven', 'org.apache:log4j-core')})
        self.assertEqual((two['tiles']['packages'], two['tiles']['environments_with']), (2, 1))
        self.assertEqual(self.by_package(two)[('npm', 'left-pad')]['projects'], 1)
        self.assertEqual(self.by_package(two)[('npm', 'left-pad')]['open_findings'], 0)   # env1's finding is outside

        from models.native import NativeProject
        product = self.db.session.get(NativeProject, self.project1).prod_type_id
        self.assertEqual(self.overview(product_type_id=product)['tiles']['packages'], 3)
        self.assertEqual(self.overview(product_type_id=product + 999)['tiles']['packages'], 0)

    def test_an_environment_without_a_list_is_counted_as_without_an_inventory(self):
        self.seed()
        self.environment('NoList', self.project1)
        result = self.overview(project_id=self.project1)
        self.assertEqual((result['tiles']['environments_with'], result['tiles']['environments_without']), (2, 1))

    def test_paging_is_in_sql_and_a_page_past_the_end_is_the_last(self):
        self.scan([('npm', '', f'pkg-{i:02d}', '1.0.0') for i in range(7)], env=self.env1)
        first = self.overview(page_size=3)
        last = self.overview(page_size=3, page=99)
        self.assertEqual((first['total'], first['pages'], len(first['rows'])), (7, 3, 3))
        self.assertEqual((last['page'], [r['package'] for r in last['rows']]), (3, ['pkg-06']))

    def test_the_licence_column_reads_the_licence_findings_and_the_policy(self):
        self.seed()
        self.licence_finding('left-pad', '1.1.0', 'GPL-3.0-only', env=self.env1)
        self.licence_finding('left-pad', '1.1.0', 'MIT', env=self.env1, active=False)          # not open
        self.licence_finding('foo-bar', '9.9', 'MIT', env=self.env1)                           # a version not held
        rows = self.by_package(self.overview())
        self.assertEqual(rows[('npm', 'left-pad')]['licences'], [('GPL-3.0-only', None)])     # no policy: no verdict
        self.assertEqual(rows[('pypi', 'foo-bar')]['licences'], [])
        self.policy({'GPL-3.0-only': 'deny'})
        rows = self.by_package(self.overview())
        self.assertEqual(rows[('npm', 'left-pad')]['licences'], [('GPL-3.0-only', 'deny')])


class OverviewScopeTest(OverviewBase):
    """A viewer sees exactly the packages of the projects `granted_project_scope` names: the rows, the tiles and the
    counts. `inv_dev` holds a grant on project one; log4j-core lives only in project two."""

    def setUp(self):
        super().setUp()
        self.seed()
        self.scanner_finding('CVE-2024-7', 'left-pad', '1.1.0', env=self.env2, severity='Critical')
        self.scanner_finding('CVE-2024-8', 'org.apache:log4j-core', '2.14.1', env=self.env2)

    def scope_of(self, user_id):
        from models import User
        from services.access_service import granted_project_scope
        return granted_project_scope(self.db.session.get(User, user_id))

    def test_a_package_only_in_another_project_is_never_seen_nor_counted(self):
        scope = self.scope_of(GRANTED)
        self.assertEqual(set(scope) & {self.project1, self.project2}, {self.project1})
        result = self.overview(project_ids=scope)
        rows = self.by_package(result)
        self.assertNotIn(('maven', 'org.apache:log4j-core'), rows)
        self.assertEqual(result['tiles']['packages'], 2)
        self.assertEqual(result['tiles']['packages_with_open'], 0)                 # both findings are in project two
        self.assertNotIn('maven', dict(result['tiles']['ecosystems']))
        self.assertEqual(result['tiles']['environments_with'], 2)
        pad = rows[('npm', 'left-pad')]
        self.assertEqual((pad['projects'], pad['environments'], pad['open_findings'], pad['top_severity']),
                         (1, 2, 0, None))
        self.assertEqual({pid for pid, _name in result['projects']}, {self.project1})
        # A Project id outside the scope matches nothing; it never widens the scope.
        outside = self.overview(project_ids=scope, project_id=self.project2)
        self.assertEqual((outside['rows'], outside['tiles']['packages']), ([], 0))

    def test_a_user_with_no_grant_sees_nothing(self):
        result = self.overview(project_ids=self.scope_of(PLAIN))
        self.assertEqual((result['rows'], result['tiles']['packages'], result['projects']), ([], 0, []))

    def test_the_page_shows_the_same_scope(self):
        def seen(user_id):
            body = self.client_as(user_id).get('/components/search').get_data(as_text=True)
            packages = set(re.findall(r'data-overview-row data-ecosystem="([^"]+)" data-package="([^"]+)"', body))
            tile = re.search(r'data-overview-tile="packages">.*?fs-2 fw-extra-bold text-dark">(\d+)<', body, re.S)
            return packages, int(tile.group(1))
        self.assertEqual(seen(ADMIN), ({('npm', 'left-pad'), ('pypi', 'foo-bar'),
                                        ('maven', 'org.apache:log4j-core')}, 3))
        self.assertEqual(seen(GRANTED), ({('npm', 'left-pad'), ('pypi', 'foo-bar')}, 2))
        self.assertEqual(seen(PLAIN), (set(), 0))
        body = self.client_as(GRANTED).get('/components/search').get_data(as_text=True)
        self.assertNotIn('data-package="org.apache:log4j-core"', body)
        choices = re.search(r'<select[^>]*id="overviewProject"[^>]*name="product_id".*?</select>', body, re.S).group(0)
        self.assertNotIn(f'value="{self.project2}"', choices)                    # not even as a filter choice
        self.assertIn(f'value="{self.project1}"', choices)


class OverviewPageTest(OverviewBase):

    def get(self, path='/components/search', user=ADMIN, **query):
        return self.client_as(user).get(path, query_string=query)

    def test_the_page_opens_with_the_overview_and_a_row_leads_to_the_search_for_its_package(self):
        self.seed()
        response = self.get()
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('id="componentsSearch"', body)                              # the search box stays on top
        self.assertIn('data-components-overview', body)
        for tile in ('packages', 'environments', 'open', 'ecosystems'):
            self.assertIn(f'data-overview-tile="{tile}"', body)
        self.assertIn('href="/components/search?q=left-pad&amp;ecosystem=npm"', body)
        self.assertIn('href="/components/coverage"', body)

    def test_a_search_shows_its_results_and_no_overview(self):
        self.seed()
        body = self.get(q='left-pad').get_data(as_text=True)
        self.assertIn('data-component-row', body)
        self.assertNotIn('data-components-overview', body)

    def test_the_filters_are_kept_in_the_paging_links(self):
        from services.component_inventory_service import OVERVIEW_PAGE_SIZE
        self.scan([('npm', '', f'pkg-{i:03d}', '1.0.0') for i in range(OVERVIEW_PAGE_SIZE + 1)], env=self.env1)
        body = self.get(eco='npm', product_id=self.project1, open='', page=1).get_data(as_text=True)
        link = re.search(r'href="(/components/search\?page=2[^"#]*)', body)
        self.assertIsNotNone(link, 'no link to page 2')
        self.assertIn('eco=npm', link.group(1))
        self.assertIn(f'product_id={self.project1}', link.group(1))

    def test_an_unknown_filter_value_is_dropped_not_an_error(self):
        self.seed()
        response = self.get(eco='nonsense', product_id='x', product_type_id='y')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(re.findall(r'data-overview-row ', response.get_data(as_text=True))), 3)

    def test_an_empty_scope_says_there_is_no_list_yet(self):
        body = self.get(user=PLAIN).get_data(as_text=True)
        self.assertIn('data-overview-empty', body)
        self.assertNotIn('data-overview-row', body)


class OverviewOsAndRuntimeTest(OverviewBase):
    """INV-06 part 4 (K5): OS packages and JDKs in the overview, and its Runtimes tile."""

    def seed_runtimes(self):
        """env1: Corretto 21.0.12 (twice: two streams) and 21.0.14, a glibc rpm, the distribution row; the second
        environment: Corretto 21.0.12 and Temurin 17.0.9; env2 of project two: Corretto 8.0.432."""
        self.second = self.environment('Second', self.project1)
        self.scan([('jdk', '', 'corretto', '21.0.12'), ('amazon:2023', '', 'glibc', '2.34-1.amzn2023'),
                   ('os', '', 'amazon', '2023'), ('npm', '', 'left-pad', '1.1.0')], env=self.env1, title='dc')
        self.scan([('jdk', '', 'corretto', '21.0.12'), ('jdk', '', 'corretto', '21.0.14')], env=self.env1,
                  title='trivy', tool=TRIVY)
        self.scan([('jdk', '', 'corretto', '21.0.12'), ('jdk', '', 'temurin', '17.0.9')], env=self.second, title='dc')
        self.scan([('jdk', '', 'corretto', '8.0.432')], env=self.env2, title='dc')

    def test_the_runtimes_tile_counts_the_environments_per_vendor_and_major_version(self):
        self.seed_runtimes()
        runtimes = self.overview()['tiles']['runtimes']
        self.assertEqual(runtimes, [{'vendor': 'corretto', 'major': '21', 'environments': 2},
                                    {'vendor': 'corretto', 'major': '8', 'environments': 1},
                                    {'vendor': 'temurin', 'major': '17', 'environments': 1}])
        # One environment holding two versions of a major (21.0.12 and 21.0.14) is still one environment.
        self.assertEqual(self.overview(project_id=self.project1)['tiles']['runtimes'],
                         [{'vendor': 'corretto', 'major': '21', 'environments': 2},
                          {'vendor': 'temurin', 'major': '17', 'environments': 1}])
        self.assertEqual(self.overview(project_ids=[self.project2])['tiles']['runtimes'],
                         [{'vendor': 'corretto', 'major': '8', 'environments': 1}])
        self.assertEqual(self.overview(project_ids=[])['tiles']['runtimes'], [])

    def test_the_tile_ignores_the_table_filters(self):
        self.seed_runtimes()
        self.assertEqual(len(self.overview(ecosystem='npm')['tiles']['runtimes']), 3)

    def test_os_packages_and_jdks_are_rows_and_the_distribution_row_is_not(self):
        self.seed_runtimes()
        result = self.overview()
        rows = self.by_package(result)
        self.assertIn(('amazon:2023', 'glibc'), rows)
        self.assertEqual(rows[('jdk', 'corretto')]['versions'], ['8.0.432', '21.0.12', '21.0.14'])
        self.assertEqual(rows[('jdk', 'corretto')]['environments'], 3)
        self.assertFalse([key for key in rows if key[0] == 'os'])
        ecosystems = dict(result['tiles']['ecosystems'])
        self.assertNotIn('os', ecosystems)
        self.assertEqual((ecosystems['jdk'], ecosystems['amazon:2023']), (2, 1))
        self.assertEqual(result['tiles']['packages'], sum(ecosystems.values()))
        only_os = self.overview(ecosystem='amazon:2023')
        self.assertEqual([row['package'] for row in only_os['rows']], ['glibc'])

    def test_an_os_package_counts_the_open_findings_of_its_name_and_version(self):
        self.seed_runtimes()
        self.scanner_finding('CVE-2025-1', 'glibc', '2.34-1.amzn2023', env=self.env1, tool=TRIVY, severity='High')
        row = self.by_package(self.overview())[('amazon:2023', 'glibc')]
        self.assertEqual((row['open_findings'], row['top_severity']), (1, 'High'))


class OverviewOsAndRuntimePageTest(OverviewBase):

    def get(self, path='/components/search', user=ADMIN, **query):
        return self.client_as(user).get(path, query_string=query)

    def test_the_page_shows_the_runtimes_tile_and_a_link_per_vendor_and_major_version(self):
        self.scan([('jdk', '', 'corretto', '21.0.12'), ('amazon:2023', '', 'glibc', '2.34-1.amzn2023'),
                   ('os', '', 'amazon', '2023')], env=self.env1)
        body = self.get().get_data(as_text=True)
        self.assertIn('data-overview-tile="runtimes"', body)
        self.assertIn('href="/components/search?eco=jdk"', body)
        self.assertRegex(body, r'data-overview-runtime="corretto" data-major="21" data-environments="1"')
        self.assertRegex(body, r'q=corretto&amp;ecosystem=jdk&amp;version=%3E%3D(\+|%20)21')
        self.assertIn('<option value="amazon:2023"', body, 'the search box offers the OS keys of the tiles')
        self.assertNotIn('<option value="os"', body)

    def test_no_runtime_means_no_runtime_links_but_the_tile_stays(self):
        self.scan([('npm', '', 'left-pad', '1.1.0')], env=self.env1)
        body = self.get().get_data(as_text=True)
        self.assertIn('data-overview-tile="runtimes"', body)
        self.assertNotIn('data-overview-runtimes', body)

    def test_the_jdk_filter_shows_the_runtime_rows(self):
        self.scan([('jdk', '', 'corretto', '21.0.12'), ('npm', '', 'left-pad', '1.1.0')], env=self.env1)
        body = self.get(eco='jdk').get_data(as_text=True)
        self.assertEqual(len(re.findall(r'data-overview-row ', body)), 1)
        self.assertIn('data-ecosystem="jdk"', body)
        drill = self.get(q='corretto', ecosystem='jdk', version='>= 21, < 22')
        self.assertEqual(drill.status_code, 200)
        self.assertEqual(len(re.findall(r'data-component-row', drill.get_data(as_text=True))), 1)
