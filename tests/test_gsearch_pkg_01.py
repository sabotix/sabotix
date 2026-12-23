"""GSEARCH-PKG-01: the top search box (`/api/search`) finds packages and Java runtimes. Plan:
internal plan GSEARCH-PKG-01.

Run with `vm_pytest.sh --guard-lite <wt> <label> tests/test_gsearch_pkg_01.py tests/test_cvp_02_internal_links.py
tests/test_routes_dashboard.py -q -n 2`.

- up to five packages of the current lists (`component_inventory_service.search_suggestions`), one per (ecosystem,
  package), most environments first and then package, each linking to the Components search for it;
- a package that exists only in a project outside the viewer's grant is never returned, and the cache keeps two
  viewers' answers apart;
- a `java` or `jdk` query adds the Runtimes tile's runtimes, linked like the overview's chip;
- the last row ("search components") is there from two characters on and not for a finding or advisory id;
- the package lookup is three statements (the current lists, the exclusion settings, the grouped match; four with the
  runtimes) however much the inventory holds.
"""
import os
import sys
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import sql_counter
from tests.lic_support import ADMIN, GRANTED, PLAIN, LicBase


class SearchBoxBase(LicBase):

    def setUp(self):
        super().setUp()
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()

    def tearDown(self):
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()
        super().tearDown()

    def seed(self):
        """project one: `Main` and `Second`; project two: `Main`.

        - npm `javaparser` in all three environments (two of them in project one);
        - maven `javax.annotation:javax.annotation-api` in project one's `Main` only;
        - maven `com.secret:java-secret-lib` in project two only;
        - jdk corretto 21 in both of project one's environments, corretto 17 in `Main`, temurin 17 in project two."""
        self.second = self.environment('Second', self.project1)
        self.scan([('npm', '', 'javaparser', '1.0.0'), ('maven', 'javax.annotation', 'javax.annotation-api', '1.3.2'),
                   ('jdk', '', 'corretto', '21.0.12'), ('jdk', '', 'corretto', '17.0.9'),
                   ('npm', '', 'left-pad', '1.1.0')], env=self.env1)
        self.scan([('npm', '', 'javaparser', '1.0.0'), ('jdk', '', 'corretto', '21.0.14')], env=self.second)
        self.scan([('npm', '', 'javaparser', '2.0.0'), ('maven', 'com.secret', 'java-secret-lib', '1.0.0'),
                   ('jdk', '', 'temurin', '17.0.9')], env=self.env2)

    def items(self, query, user=ADMIN):
        response = self.client_as(user).get('/api/search', query_string={'q': query})
        self.assertEqual(response.status_code, 200)
        return response.get_json()

    def of_type(self, items, kind):
        return [item for item in items if item['type'] == kind]

    def link(self, item):
        parts = urlsplit(item['href'])
        return parts.path, {key: values[0] for key, values in parse_qs(parts.query).items()}


class PackageRowsTest(SearchBoxBase):

    def test_packages_are_listed_by_environments_then_package_each_with_its_link(self):
        self.seed()
        packages = self.of_type(self.items('java'), 'package')
        self.assertEqual([(p['ecosystem'], p['name'], p['environments']) for p in packages],
                         [('npm', 'javaparser', 3),
                          ('maven', 'com.secret:java-secret-lib', 1),
                          ('maven', 'javax.annotation:javax.annotation-api', 1)])
        self.assertEqual(self.link(packages[0]), ('/components/search', {'q': 'javaparser', 'ecosystem': 'npm'}))
        self.assertEqual(self.link(packages[2]), ('/components/search', {
            'q': 'javax.annotation:javax.annotation-api', 'ecosystem': 'maven'}))

    def test_at_most_five_packages(self):
        self.scan([('npm', '', f'pkgx-{n}', '1.0.0') for n in range(8)], env=self.env1)
        self.scan([('npm', '', 'pkgx-7', '1.0.0')], env=self.env2)
        packages = self.of_type(self.items('pkgx'), 'package')
        self.assertEqual([p['name'] for p in packages],
                         ['pkgx-7', 'pkgx-0', 'pkgx-1', 'pkgx-2', 'pkgx-3'])

    def test_only_the_newest_list_of_a_stream_is_read(self):
        from datetime import date, timedelta
        self.scan([('npm', '', 'gonepkg', '1.0.0')], env=self.env1, title='dc', scan_date=date.today() - timedelta(days=3))
        self.scan([('npm', '', 'keptpkg', '1.0.0')], env=self.env1, title='dc')
        items = self.items('gonepkg')
        self.assertEqual(self.of_type(items, 'package'), [])
        self.assertEqual([p['name'] for p in self.of_type(self.items('keptpkg'), 'package')], ['keptpkg'])

    def test_a_package_only_in_another_project_is_never_returned(self):
        self.seed()
        mine = self.items('java', user=GRANTED)
        names = [p['name'] for p in self.of_type(mine, 'package')]
        self.assertEqual(names, ['javaparser', 'javax.annotation:javax.annotation-api'])
        self.assertEqual(self.of_type(mine, 'package')[0]['environments'], 2)    # project one's two environments only
        self.assertNotIn('java-secret-lib', str(mine))
        self.assertEqual(self.of_type(self.items('java-secret', user=GRANTED), 'package'), [])
        self.assertEqual(self.of_type(self.items('java', user=PLAIN), 'package'), [])
        self.assertEqual(self.of_type(self.items('java', user=PLAIN), 'runtime'), [])

    def test_a_single_character_looks_up_no_package(self):
        self.seed()
        items = self.items('j')
        self.assertEqual([i for i in items if i['type'] in ('package', 'runtime', 'components_search')], [])

    def test_the_cache_keeps_two_scopes_apart(self):
        self.seed()
        cache = self.app.config['CACHE']
        admin_first = self.of_type(self.items('javaparser', user=ADMIN), 'package')
        granted_first = self.of_type(self.items('javaparser', user=GRANTED), 'package')
        self.assertEqual((admin_first[0]['environments'], granted_first[0]['environments']), (3, 2))
        self.assertIsNotNone(cache.get('search:v3:staff:all:javaparser'))
        self.assertIsNotNone(cache.get(f'search:v3:standard:u{GRANTED}:javaparser'))
        # Both answers are now served from the cache and are still each viewer's own.
        self.assertEqual(self.of_type(self.items('javaparser', user=GRANTED), 'package'), granted_first)
        self.assertEqual(self.of_type(self.items('javaparser', user=ADMIN), 'package'), admin_first)
        # A second user with a different scope (no grant) gets neither of them.
        self.assertEqual(self.of_type(self.items('javaparser', user=PLAIN), 'package'), [])
        self.assertEqual(self.of_type(self.items('java-secret', user=ADMIN), 'package')[0]['name'],
                         'com.secret:java-secret-lib')
        self.assertEqual(self.of_type(self.items('java-secret', user=GRANTED), 'package'), [])


class RuntimeRowsTest(SearchBoxBase):

    def test_java_and_jdk_add_the_runtimes_in_the_tiles_order(self):
        self.seed()
        for query in ('java', 'JDK', ' Java '):
            with self.subTest(query=query):
                runtimes = self.of_type(self.items(query), 'runtime')
                self.assertEqual([(r['name'], r['environments']) for r in runtimes],
                                 [('corretto 21', 2), ('corretto 17', 1), ('temurin 17', 1)])
                self.assertEqual(self.link(runtimes[0]), ('/components/search', {
                    'q': 'corretto', 'ecosystem': 'jdk', 'version': '>= 21, < 22'}))

    def test_the_runtimes_follow_the_viewers_scope(self):
        self.seed()
        runtimes = self.of_type(self.items('jdk', user=GRANTED), 'runtime')
        self.assertEqual([(r['name'], r['environments']) for r in runtimes], [('corretto 21', 2), ('corretto 17', 1)])

    def test_other_queries_add_no_runtime(self):
        self.seed()
        for query in ('javap', 'corretto', 'jd'):
            with self.subTest(query=query):
                self.assertEqual(self.of_type(self.items(query), 'runtime'), [])

    def test_a_major_that_is_not_digits_links_without_a_range(self):
        self.scan([('jdk', '', 'weird', 'ea-build')], env=self.env1)
        runtime = self.of_type(self.items('jdk'), 'runtime')[0]
        self.assertEqual(self.link(runtime), ('/components/search', {'q': 'weird', 'ecosystem': 'jdk'}))


class ComponentsSearchRowTest(SearchBoxBase):

    def test_the_last_row_searches_the_components_for_what_was_typed(self):
        self.seed()
        for query in ('ja', 'java', 'nothing-like-this'):
            with self.subTest(query=query):
                items = self.items(query)
                self.assertEqual(items[-1]['type'], 'components_search')
                self.assertEqual(self.link(items[-1]), ('/components/search', {'q': query}))
                self.assertEqual(len(self.of_type(items, 'components_search')), 1)

    def test_no_row_for_a_finding_or_advisory_id_or_one_character(self):
        self.seed()
        for query in ('#123', '123', 'CVE-2024-1234', 'cve-2024-1234', 'GHSA-xxxx-xxxx-xxxx', 'j', '#'):
            with self.subTest(query=query):
                self.assertEqual([i for i in self.items(query) if i['type'] in ('package', 'runtime',
                                                                              'components_search')], [])

    def test_a_viewer_without_a_grant_still_gets_the_row_but_no_package(self):
        self.seed()
        items = self.items('java', user=PLAIN)
        self.assertEqual([i['type'] for i in items], ['components_search'])


class PackageLookupBudgetTest(SearchBoxBase):

    def count(self, query, scope):
        from services.component_inventory_service import search_suggestions
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            found = search_suggestions(self.db.session, query, scope)
        return found, seen

    def test_the_lookup_is_three_selects_and_four_with_the_runtimes_whatever_the_inventory_holds(self):
        self.seed()
        self.count('javaparser', None)                       # the exclusion settings are read once, then known
        found, small = self.count('javaparser', None)
        self.assertEqual(len(found['packages']), 1)
        self.scan([('npm', '', f'javaparser-extra-{n}', '1.0.0') for n in range(60)], env=self.env1,
                  title='extra')
        self.scan([('jdk', '', f'vendor{n}', f'{n}.0.1') for n in range(15)], env=self.second,
                  title='extra')
        found, large = self.count('javaparser', None)
        self.assertEqual(len(found['packages']), 5)
        self.assertEqual(len(small), 3, small)
        self.assertEqual(len(large), len(small), large)
        found, with_runtimes = self.count('java', None)
        self.assertGreater(len(found['runtimes']), 15)
        self.assertEqual(len(with_runtimes), len(large) + 1, with_runtimes)

    def test_under_two_characters_and_an_empty_scope_read_nothing(self):
        self.seed()
        for query, scope in (('j', None), ('', None), ('javaparser', [])):
            with self.subTest(query=query, scope=scope):
                found, seen = self.count(query, scope)
                self.assertEqual((found, len(seen)), ({'packages': [], 'runtimes': []}, 0))
