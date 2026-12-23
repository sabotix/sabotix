"""INV-01 part 2: the installation-wide component search, the coverage gap page and the CSV
(`services/component_inventory_service.py`, `routes/components.py`).

Plan: internal plan INV-01 (K1 a, K2 a, K4 a). Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_01_component_search.py tests/test_inv_01_component_budget.py
tests/test_findings_scope_parity.py -q -n 2`.

- search: key equality and prefix (a bare artifact finds a Maven `group:artifact`), `%` and `_` are literal, an
  ecosystem narrows, a version range uses Inventory Watch's comparator and keeps a version it cannot read, only each
  stream's newest list is read, paging;
- inputs: a short name, an unknown ecosystem, a range without an ecosystem or one that cannot be read are refused (400);
- coverage gap: a scan of a package-listing scanner in the last 30 days and no list at all; a SAST-only environment, an
  old scan and an environment with a list are not there;
- CSV: the search's rows, a formula cell neutralised, refused whole above `EXPORT_MAX_ROWS`, one audit row;
- scope parity (the style of tests/test_findings_scope_parity.py): for an administrator (None), a user with no grant
  ([]) and a user with a grant on one project, the search, the gap page and the CSV show the projects
  `granted_project_scope` names and no others; the viewer baseline is not a grant here.
"""
import csv
import io
import os
import re
import sys
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inv_support import InvUsersBase
from tests.inventory_match_support import DC, SBOM, TRIVY

ADMIN, PLAIN, GRANTED = 's01_admin', 'inv_plain', 'inv_dev'


class SearchBase(InvUsersBase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.app.app_context():
            from models import db
            from models.native import NativeEnvironment, NativeScanTool
            tool = NativeScanTool.query.filter_by(name='Semgrep JSON Report').first() or NativeScanTool(name='Semgrep JSON Report')
            db.session.add(tool)
            envs = {name: NativeEnvironment(name=name, product_id=project)
                    for name, project in (('GapOne', cls.project1), ('GapTwo', cls.project2),
                                          ('SastOnly', cls.project1), ('OldScan', cls.project1))}
            db.session.add_all(envs.values())
            db.session.flush()
            cls.semgrep = tool.id
            cls.gap_env = {name: env.id for name, env in envs.items()}
            db.session.commit()
            db.session.remove()

    def listless_scan(self, env, tool=DC, days_ago=1):
        """A scan of `env` that carries no package list (the scanner ran; nothing was stored)."""
        from models.native import NativeTest
        tool_id = self.semgrep if tool == 'semgrep' else self.tools[tool]
        test = NativeTest(environment_id=env, scan_tool_id=tool_id, title='gap', scan_date=date.today() - timedelta(days=days_ago))
        self.db.session.add(test)
        self.db.session.commit()
        return test

    def search(self, user=None, **kwargs):
        from services.component_inventory_service import read_query, search
        name, eco, spec = read_query(kwargs.pop('name'), kwargs.pop('ecosystem', None), kwargs.pop('version', None))
        return search(self.db.session, name=name, ecosystem=eco, version_spec=spec,
                      project_ids=kwargs.pop('project_ids', None), **kwargs)

    def packages(self, result):
        return sorted(r['name'] for r in result['rows'])


class SearchServiceTest(SearchBase):

    def test_a_name_finds_the_key_and_the_keys_that_start_with_it(self):
        self.scan([('maven', 'org.apache.logging.log4j', 'log4j-core', '2.14.1'),
                   ('maven', 'org.apache.logging.log4j', 'log4j-api', '2.14.1'),
                   ('npm', '', 'log4js', '1.0.0'), ('npm', '', 'left-pad', '1.1.0')])
        api, core = 'org.apache.logging.log4j:log4j-api', 'org.apache.logging.log4j:log4j-core'   # the report's spelling
        self.assertEqual(self.packages(self.search(name='log4j')), ['log4js', api, core])
        self.assertEqual(self.packages(self.search(name='log4j', ecosystem='maven')), [api, core])
        self.assertEqual(self.packages(self.search(name='log4j-core', ecosystem='Maven')), [core])
        self.assertEqual(self.packages(self.search(name='org.apache.logging.log4j:log4j-c')), [core])

    def test_the_key_is_normalised_by_the_ecosystems_rule(self):
        self.scan([('pypi', '', 'Foo_Bar', '1.0.0'), ('npm', '', 'Foo_Bar', '1.0.0')])
        self.assertEqual([r['name'] for r in self.search(name='FOO.bar', ecosystem='pypi')['rows']], ['Foo_Bar'])
        self.assertEqual([r['ecosystem'] for r in self.search(name='foo-bar', ecosystem='pypi')['rows']], ['pypi'])
        self.assertEqual([r['ecosystem'] for r in self.search(name='foo_bar', ecosystem='npm')['rows']], ['npm'])

    def test_percent_and_underscore_are_literal(self):
        self.scan([('npm', '', 'log4j-core', '1.0.0'), ('npm', '', 'a_b-lib', '1.0.0')])
        self.assertEqual(self.search(name='log4_')['rows'], [])
        self.assertEqual(self.search(name='%%')['rows'], [])
        self.assertEqual(self.packages(self.search(name='a_b')), ['a_b-lib'])

    def test_only_the_newest_list_of_a_stream_is_read(self):
        self.scan([('npm', '', 'old-pkg', '1.0.0')], scan_date=date.today() - timedelta(days=9))
        self.scan([('npm', '', 'new-pkg', '2.0.0')], scan_date=date.today())
        self.assertEqual(self.search(name='old-pkg')['rows'], [])
        self.assertEqual(self.packages(self.search(name='new-pkg')), ['new-pkg'])

    def test_a_package_version_listed_by_several_scanners_is_one_row_naming_them_all(self):
        newest = date.today() - timedelta(days=1)
        self.scan([('npm', '', 'left-pad', '1.1.0')], tool=DC, scan_date=newest - timedelta(days=3))
        self.scan([('npm', '', 'left-pad', '1.1.0')], tool=TRIVY, scan_date=newest)
        self.scan([('npm', '', 'left-pad', '1.1.0'), ('npm', '', 'left-pad', '1.2.0')], tool=SBOM,
                  scan_date=newest - timedelta(days=1))
        result = self.search(name='left-pad')
        self.assertEqual(result['total'], 2)
        self.assertEqual([(r['version'], r['scanners']) for r in result['rows']],
                         [('1.1.0', sorted([DC, TRIVY, SBOM])), ('1.2.0', [SBOM])])
        self.assertEqual(result['rows'][0]['scan_date'], newest)
        ranged = self.search(name='left-pad', ecosystem='npm', version='< 1.2')
        self.assertEqual((ranged['total'], [r['version'] for r in ranged['rows']]), (1, ['1.1.0']))

    def test_a_row_names_its_project_environment_scanner_and_scan_date(self):
        day = date.today() - timedelta(days=2)
        self.scan([('npm', '', 'left-pad', '1.1.0')], env=self.env2, scan_date=day, tool=TRIVY)
        (row,) = self.search(name='left-pad')['rows']
        self.assertEqual((row['project'], row['project_id'], row['environment'], row['environment_id']),
                         ('s01-two', self.project2, 'Main', self.env2))
        self.assertEqual((row['scanners'], row['scan_date'], row['version'], row['readable']), ([TRIVY], day, '1.1.0', None))

    def test_a_version_range_keeps_the_versions_inside_it_and_the_ones_it_cannot_read(self):
        self.scan([('maven', 'org.apache', 'log4j-core', '2.14.1'), ('maven', 'org.apache', 'log4j-core', '2.16.0'),
                   ('maven', 'org.apache', 'log4j-core', '2.17.1')])
        found = self.search(name='log4j-core', ecosystem='maven', version='< 2.17.1')
        self.assertEqual([(r['version'], r['readable']) for r in found['rows']], [('2.14.1', True), ('2.16.0', True)])
        self.assertEqual(found['total'], 2)
        both = self.search(name='log4j-core', ecosystem='maven', version='>= 2.16.0, < 2.17.1')
        self.assertEqual([r['version'] for r in both['rows']], ['2.16.0'])

    def test_a_version_it_cannot_read_is_listed_as_unreadable_not_dropped(self):
        self.scan([('pypi', '', 'weird', 'weird-build'), ('pypi', '', 'weird', '1.0'), ('pypi', '', 'weird', '3.0')])
        found = self.search(name='weird', ecosystem='pypi', version='< 2.0')
        self.assertEqual(sorted((r['version'], r['readable']) for r in found['rows']),
                         [('1.0', True), ('weird-build', False)])

    def test_paging_is_by_page_size_and_a_page_past_the_end_is_the_last(self):
        self.scan([('npm', '', f'pkg-{i}', '1.0.0') for i in range(7)])
        first = self.search(name='pkg', page_size=3)
        self.assertEqual((first['pages'], first['total'], len(first['rows'])), (3, 7, 3))
        last = self.search(name='pkg', page_size=3, page=99)
        self.assertEqual((last['page'], [r['name'] for r in last['rows']]), (3, ['pkg-6']))
        ranged = self.search(name='pkg', ecosystem='npm', version='>= 1.0.0', page_size=3, page=99)
        self.assertEqual((ranged['page'], ranged['total'], len(ranged['rows'])), (3, 7, 1))

    def test_an_empty_scope_reads_nothing_and_a_list_reads_those_projects(self):
        self.scan([('npm', '', 'left-pad', '1.1.0')], env=self.env1)
        self.scan([('npm', '', 'left-pad', '1.1.0')], env=self.env2)
        self.assertEqual(self.search(name='left-pad', project_ids=[])['rows'], [])
        self.assertEqual([r['project_id'] for r in self.search(name='left-pad', project_ids=[self.project2])['rows']],
                         [self.project2])
        self.assertEqual(len(self.search(name='left-pad', project_ids=None)['rows']), 2)

    def test_the_export_refuses_a_result_above_the_limit_whole(self):
        from services import component_inventory_service as svc
        self.scan([('npm', '', f'pkg-{i}', '1.0.0') for i in range(5)])
        with patch.object(svc, 'EXPORT_MAX_ROWS', 4):
            with self.assertRaises(svc.SearchTooLarge) as caught:
                svc.export_rows(self.db.session, name='pkg')
            self.assertEqual(caught.exception.total, 5)
            with self.assertRaises(svc.SearchTooLarge):
                svc.export_rows(self.db.session, name='pkg', ecosystem='npm', version_spec='>= 0.0.1')
            self.assertEqual(len(svc.export_rows(self.db.session, name='pkg-1')), 1)
        self.assertEqual(svc.EXPORT_MAX_ROWS, 50000)

    def test_the_inputs_are_checked(self):
        from services.component_inventory_service import SearchError, read_query
        for args, field in ((('a',), 'name'), (('  ',), 'name'), (('x' * 201,), 'name'),
                            (('left-pad', 'cobol'), 'ecosystem'), (('left-pad', None, '< 2'), 'version'),
                            (('left-pad', 'npm', 'older than two'), 'version'), (('left-pad', 'npm', '<'), 'version')):
            with self.assertRaises(SearchError, msg=args) as caught:
                read_query(*args)
            self.assertEqual(caught.exception.field, field, args)
        self.assertEqual(read_query(' left-pad ', 'NPM', ' >= 1, < 2 '), ('left-pad', 'npm', '>= 1, < 2'))
        self.assertEqual(read_query('left-pad'), ('left-pad', None, None))


class CoverageGapTest(SearchBase):

    def gap(self, **kwargs):
        from services.component_inventory_service import coverage_gap
        return coverage_gap(self.db.session, **kwargs)

    def test_an_environment_scanned_by_a_package_lister_with_no_list_is_a_gap(self):
        self.listless_scan(self.gap_env['GapOne'], tool=DC, days_ago=3)
        self.listless_scan(self.gap_env['GapTwo'], tool=TRIVY, days_ago=1)
        rows = self.gap()
        self.assertEqual([(r['project'], r['environment'], r['scanner']) for r in rows],
                         [('s01-one', 'GapOne', DC), ('s01-two', 'GapTwo', TRIVY)])
        self.assertEqual(rows[0]['scan_date'], date.today() - timedelta(days=3))

    def test_a_sast_only_an_old_scan_and_an_environment_with_a_list_are_not_gaps(self):
        self.listless_scan(self.gap_env['SastOnly'], tool='semgrep')
        self.listless_scan(self.gap_env['OldScan'], tool=DC, days_ago=45)
        self.scan([('npm', '', 'left-pad', '1.1.0')], env=self.env1)
        self.listless_scan(self.env1, tool=TRIVY)                      # another stream of a listed environment
        self.assertEqual(self.gap(), [])

    def test_the_newest_covered_scan_names_the_row_and_the_scope_narrows_it(self):
        self.listless_scan(self.gap_env['GapOne'], tool=DC, days_ago=5)
        self.listless_scan(self.gap_env['GapOne'], tool=TRIVY, days_ago=1)
        self.listless_scan(self.gap_env['GapTwo'], tool=DC, days_ago=1)
        (row,) = self.gap(project_ids=[self.project1])
        self.assertEqual((row['environment'], row['scanner']), ('GapOne', TRIVY))
        self.assertEqual(self.gap(project_ids=[]), [])
        self.assertEqual(len(self.gap(project_ids=None)), 2)


class SearchRouteTest(SearchBase):

    def get(self, user, path, **query):
        return self.client_as(user).get(path, query_string=query)

    def rows(self, response):
        return re.findall(r'data-component-row data-project-id="(\d+)" data-environment-id="(\d+)"',
                          response.get_data(as_text=True))

    def test_the_page_without_a_query_is_the_empty_form_and_the_menu_names_it(self):
        response = self.get(ADMIN, '/components/search')
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('id="componentsSearch"', body)
        self.assertNotIn('data-no-result', body)
        self.assertIn('href="/components/search"', body)                  # the sidebar entry, under Findings

    def test_a_search_lists_the_rows_with_links_to_their_project_and_environment(self):
        self.scan([('maven', 'org.apache', 'log4j-core', '2.14.1')], env=self.env1)
        response = self.get(ADMIN, '/components/search', q='log4j', ecosystem='maven', version='< 2.17.1')
        body = response.get_data(as_text=True)
        self.assertEqual(self.rows(response), [(str(self.project1), str(self.env1))])
        self.assertIn(f'/project/{self.project1}/components?environment_id={self.env1}', body)
        self.assertIn('data-components-export', body)
        self.assertNotIn('data-version-unreadable', body)

    def test_an_unreadable_version_is_marked(self):
        self.scan([('pypi', '', 'weird', 'weird-build')])
        body = self.get(ADMIN, '/components/search', q='weird', ecosystem='pypi', version='< 2').get_data(as_text=True)
        self.assertIn('data-version-unreadable', body)

    def test_an_empty_result_never_claims_absence_and_names_the_environments_without_inventory(self):
        self.listless_scan(self.gap_env['GapOne'])
        self.listless_scan(self.gap_env['GapTwo'], tool=TRIVY)
        body = self.get(ADMIN, '/components/search', q='nothing-here').get_data(as_text=True)
        self.assertIn('data-no-result', body)
        self.assertIn('data-status-band="components-no-inventory"', body)
        self.assertIn('/components/coverage', body)
        self.assertNotIn('data-components-export', body)

    def test_a_refused_input_is_a_400_with_the_form_marked(self):
        for query, field in (({'q': 'a'}, 'componentsName'), ({'q': 'left-pad', 'ecosystem': 'cobol'}, 'componentsEcosystem'),
                             ({'q': 'left-pad', 'version': '< 2'}, 'componentsVersion'),
                             ({'q': 'left-pad', 'ecosystem': 'npm', 'version': 'older than two'}, 'componentsVersion')):
            response = self.get(ADMIN, '/components/search', **query)
            body = response.get_data(as_text=True)
            self.assertEqual(response.status_code, 400, query)
            self.assertRegex(body, rf'id="{field}"[^>]*is-invalid', query)
            self.assertIn('data-status-band="components-search-error"', body, query)

    def test_the_coverage_page_lists_the_gap_environments(self):
        self.listless_scan(self.gap_env['GapOne'], days_ago=2)
        body = self.get(ADMIN, '/components/coverage').get_data(as_text=True)
        self.assertIn(f'data-coverage-row data-project-id="{self.project1}" data-environment-id="{self.gap_env["GapOne"]}"', body)
        self.assertIn('data-coverage-total="1"', body)
        self.assertNotIn('data-no-gap', body)
        self.assertIn('data-no-gap', self.get(PLAIN, '/components/coverage').get_data(as_text=True))

    def test_anonymous_calls_go_to_sign_in(self):
        for path in ('/components/search', '/components/coverage', '/components/export.csv?q=left-pad'):
            response = self.app.test_client().get(path)
            self.assertEqual(response.status_code, 302, path)
            self.assertIn('/auth/login', response.headers['Location'], path)


class CsvTest(SearchBase):

    def export(self, user=ADMIN, **query):
        return self.client_as(user).get('/components/export.csv', query_string=query)

    def table(self, response):
        return list(csv.reader(io.StringIO(response.get_data(as_text=True))))

    def test_the_csv_is_the_search_rows_with_a_header_and_one_audit_row(self):
        day = date.today() - timedelta(days=1)
        self.scan([('npm', '', 'left-pad', '1.1.0'), ('npm', '', 'left-pad', '1.2.0')], scan_date=day)
        before = len(self.audit_rows('component_search_export'))
        response = self.export(q='left-pad')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, 'text/csv')
        self.assertRegex(response.headers['Content-Disposition'], r'^attachment; filename="components-\d{8}\.csv"$')
        self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
        self.assertIn('no-store', response.headers['Cache-Control'])
        table = self.table(response)
        self.assertEqual(table[0], ['Project', 'Environment', 'Ecosystem', 'Package', 'Version', 'Scanners', 'Last seen'])
        self.assertEqual(table[1:], [['s01-one', 'Main', 'npm', 'left-pad', '1.1.0', DC, day.isoformat()],
                                     ['s01-one', 'Main', 'npm', 'left-pad', '1.2.0', DC, day.isoformat()]])
        rows = self.audit_rows('component_search_export')
        self.assertEqual(len(rows), before + 1)
        user, target_type, target_id, detail = rows[-1]
        self.assertEqual((user, target_type, target_id), (ADMIN, 'component_search', None))
        self.assertEqual(detail, 'name=left-pad; 2 rows; scope: all projects')

    def test_a_package_version_several_scanners_listed_is_one_line_with_the_scanners_joined(self):
        day = date.today() - timedelta(days=1)
        self.scan([('npm', '', 'left-pad', '1.1.0')], tool=DC, scan_date=day)
        self.scan([('npm', '', 'left-pad', '1.1.0')], tool=TRIVY, scan_date=day)
        table = self.table(self.export(q='left-pad'))
        self.assertEqual(table[1:], [['s01-one', 'Main', 'npm', 'left-pad', '1.1.0', '; '.join(sorted([DC, TRIVY])),
                                      day.isoformat()]])
        self.assertIn('; 1 rows;', self.audit_rows('component_search_export')[-1][3])

    def test_it_carries_the_same_rows_as_the_page_and_the_range_column_when_a_range_is_asked(self):
        self.scan([('pypi', '', 'weird', 'weird-build'), ('pypi', '', 'weird', '1.0'), ('pypi', '', 'weird', '3.0')])
        table = self.table(self.export(q='weird', ecosystem='pypi', version='< 2'))
        self.assertEqual(table[0][-1], 'Version in range')
        self.assertEqual(sorted((r[4], r[-1]) for r in table[1:]), [('1.0', 'yes'), ('weird-build', 'unreadable')])
        self.assertIn('range=< 2', self.audit_rows('component_search_export')[-1][3])

    def test_a_cell_that_starts_like_a_formula_is_neutralised(self):
        self.scan([('npm', '', '=cmd-pkg', '1.0.0')])
        table = self.table(self.export(q='=cmd'))
        self.assertEqual(table[1][3], "'=cmd-pkg")

    def test_a_result_above_the_limit_is_a_413_and_is_not_audited(self):
        from services import component_inventory_service as svc
        self.scan([('npm', '', f'pkg-{i}', '1.0.0') for i in range(5)])
        before = len(self.audit_rows('component_search_export'))
        with patch.object(svc, 'EXPORT_MAX_ROWS', 4):
            response = self.export(q='pkg')
        self.assertEqual((response.status_code, response.get_json()['error'], response.get_json()['limit']), (413, 'too_large', 4))
        self.assertEqual(len(self.audit_rows('component_search_export')), before)

    def test_a_refused_input_is_a_400_and_is_not_audited(self):
        before = len(self.audit_rows('component_search_export'))
        for query in ({'q': 'a'}, {'q': 'left-pad', 'ecosystem': 'cobol'}, {'q': 'left-pad', 'version': '< 2'}, {}):
            response = self.export(**query)
            self.assertEqual((response.status_code, response.get_json()['error']), (400, 'invalid'), query)
        self.assertEqual(len(self.audit_rows('component_search_export')), before)


class ScopeParityTest(SearchBase):
    """The three pages show the projects `granted_project_scope` names and no others."""

    def setUp(self):
        super().setUp()
        for env in (self.env1, self.env2):
            self.scan([('npm', '', 'left-pad', '1.1.0')], env=env)
        self.listless_scan(self.gap_env['GapOne'])
        self.listless_scan(self.gap_env['GapTwo'])
        self.project_names = {self.project1: 's01-one', self.project2: 's01-two'}

    def scope_of(self, user_id):
        from models import User
        from services.access_service import granted_project_scope
        scope = granted_project_scope(self.db.session.get(User, user_id))
        return set(self.project_names) if scope is None else set(scope) & set(self.project_names)

    def seen(self, user_id):
        client = self.client_as(user_id)
        search = client.get('/components/search', query_string={'q': 'left-pad'}).get_data(as_text=True)
        gap = client.get('/components/coverage').get_data(as_text=True)
        export = client.get('/components/export.csv', query_string={'q': 'left-pad'}).get_data(as_text=True)
        names = {name: pid for pid, name in self.project_names.items()}
        return (
            {int(p) for p in re.findall(r'data-component-row data-project-id="(\d+)"', search)},
            {int(p) for p in re.findall(r'data-coverage-row data-project-id="(\d+)"', gap)},
            {names[row[0]] for row in list(csv.reader(io.StringIO(export)))[1:]},
        )

    def test_each_page_shows_exactly_the_granted_scope(self):
        for user_id in (ADMIN, PLAIN, GRANTED):
            expected = self.scope_of(user_id)
            self.assertEqual(self.seen(user_id), (expected, expected, expected), user_id)

    def test_the_three_users_really_differ(self):
        self.assertEqual(self.scope_of(ADMIN), {self.project1, self.project2})
        self.assertEqual(self.scope_of(PLAIN), set())
        self.assertEqual(self.scope_of(GRANTED), {self.project1})

    def test_the_viewer_baseline_is_not_a_grant_here(self):
        """A user with no grant is `viewer` on every project's own page, yet lists no project's packages here."""
        client = self.client_as(PLAIN)
        self.assertEqual(client.get(f'/project/{self.project2}/components').status_code, 200)
        self.assertEqual(self.seen(PLAIN), (set(), set(), set()))
        empty = client.get('/components/export.csv', query_string={'q': 'left-pad'})
        self.assertEqual((empty.status_code, len(list(csv.reader(io.StringIO(empty.get_data(as_text=True)))))), (200, 1))


class OsAndRuntimeSearchTest(SearchBase):
    """INV-06 part 4: the search reads OS packages (`amazon:2023`) and JDK installations (`jdk`)."""

    OS_ROWS = [('amazon:2023', '', 'glibc', '2.34-1.amzn2023'), ('amazon:2023', '', 'glibc', '2.34-9.amzn2023'),
               ('amazon:2023', '', 'glibc', '2.35-1.amzn2023'), ('os', '', 'amazon', '2023'),
               ('jdk', '', 'corretto', '21.0.12'), ('jdk', '', 'corretto', '21.0.14'), ('jdk', '', 'temurin', '17.0.9'),
               ('alpine:v3.20', '', 'musl', '1.2.5-r0'), ('alpine:v3.20', '', 'musl', '1.2.4-r1')]

    def get(self, user, path, **query):
        return self.client_as(user).get(path, query_string=query)

    def test_an_os_package_is_found_in_its_ecosystem_with_its_version_range(self):
        self.scan(self.OS_ROWS, env=self.env1)
        found = self.search(name='glibc', ecosystem='amazon:2023', version='< 2.34-5.amzn2023')
        self.assertEqual([(r['version'], r['readable'], r['ecosystem']) for r in found['rows']],
                         [('2.34-1.amzn2023', True, 'amazon:2023')])
        both = self.search(name='glibc', ecosystem='Amazon:2023', version='>= 2.34-9.amzn2023, < 2.36')
        self.assertEqual(sorted(r['version'] for r in both['rows']), ['2.34-9.amzn2023', '2.35-1.amzn2023'])
        self.assertEqual(len(self.search(name='glibc')['rows']), 3, 'without an ecosystem too')

    def test_a_jdk_is_found_by_its_vendor_with_the_jdk_order(self):
        self.scan(self.OS_ROWS, env=self.env1)
        found = self.search(name='corretto', ecosystem='jdk', version='< 21.0.13')
        self.assertEqual([r['version'] for r in found['rows']], ['21.0.12'])
        major = self.search(name='corretto', ecosystem='jdk', version='>= 21, < 22')
        self.assertEqual(sorted(r['version'] for r in major['rows']), ['21.0.12', '21.0.14'])
        self.assertEqual(self.packages(self.search(name='temurin')), ['temurin'])

    def test_the_distribution_row_is_not_a_package(self):
        from services.component_inventory_service import SearchError, read_query
        self.scan(self.OS_ROWS, env=self.env1)
        self.assertEqual(self.search(name='amazon')['rows'], [])
        self.assertEqual(self.search(name='amazon', ecosystem='amazon:2023')['rows'], [])
        with self.assertRaises(SearchError) as caught:
            read_query('amazon', 'os')
        self.assertEqual(caught.exception.field, 'ecosystem')

    def test_an_apk_distribution_takes_one_exact_version_and_no_range(self):
        from services.component_inventory_service import SearchError, read_query
        self.scan(self.OS_ROWS, env=self.env1)
        for spec in ('< 1.2.5-r1', '>= 1.2.4-r1, < 1.2.5-r1', '<= 1.2.5-r0', '== 1.2.5-r0, == 1.2.4-r1'):
            with self.assertRaises(SearchError, msg=spec) as caught:
                read_query('musl', 'alpine:v3.20', spec)
            self.assertEqual(caught.exception.field, 'version')
            self.assertIn('exact', caught.exception.message)
        for spec in ('1.2.5-r0', '= 1.2.5-r0', '== 1.2.5-r0'):
            found = self.search(name='musl', ecosystem='alpine:v3.20', version=spec)
            self.assertEqual([(r['version'], r['readable']) for r in found['rows']], [('1.2.5-r0', True)], spec)

    def test_the_choices_hold_the_os_keys_in_scope_and_jdk_but_not_os(self):
        from services.component_inventory_service import ecosystems
        self.scan(self.OS_ROWS, env=self.env1)
        self.assertEqual(ecosystems()[-1], 'jdk', 'without a session no OS key is known')
        everyone = ecosystems(self.db.session)
        self.assertIn('npm', everyone)
        self.assertIn('jdk', everyone)
        self.assertEqual([e for e in everyone if ':' in e], ['alpine:v3.20', 'amazon:2023'])
        self.assertNotIn('os', everyone)
        self.assertEqual([e for e in ecosystems(self.db.session, [self.project1]) if ':' in e],
                         ['alpine:v3.20', 'amazon:2023'])
        self.assertEqual([e for e in ecosystems(self.db.session, [self.project2]) if ':' in e], [])
        self.assertEqual([e for e in ecosystems(self.db.session, []) if ':' in e], [])

    def test_the_page_offers_the_os_keys_and_lists_the_rows_with_a_runtime_badge(self):
        self.scan(self.OS_ROWS, env=self.env1)
        body = self.get(ADMIN, '/components/search', q='corretto', ecosystem='jdk').get_data(as_text=True)
        self.assertIn('<option value="amazon:2023"', body)
        self.assertIn('<option value="jdk" selected', body)
        self.assertIn('data-runtime-badge', body)
        glibc = self.get(ADMIN, '/components/search', q='glibc', ecosystem='amazon:2023')
        self.assertEqual(len(re.findall(r'data-component-row', glibc.get_data(as_text=True))), 3)
        self.assertNotIn('data-runtime-badge', glibc.get_data(as_text=True))

    def test_an_apk_range_is_a_400_on_the_page_and_in_the_csv(self):
        self.scan(self.OS_ROWS, env=self.env1)
        query = {'q': 'musl', 'ecosystem': 'alpine:v3.20', 'version': '< 1.2.5-r1'}
        page = self.get(ADMIN, '/components/search', **query)
        self.assertEqual(page.status_code, 400)
        self.assertRegex(page.get_data(as_text=True), r'id="componentsVersion"[^>]*is-invalid')
        csv_response = self.get(ADMIN, '/components/export.csv', **query)
        self.assertEqual(csv_response.status_code, 400)
        self.assertEqual(csv_response.get_json()['field'], 'version')
