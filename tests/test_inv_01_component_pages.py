"""INV-01 part 1: a project's Components page and the service behind it (`services/component_inventory_service.py`,
`routes/components.py`).

Plan: internal plan INV-01. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_01_component_pages.py tests/test_inv_01_component_budget.py
tests/test_inventory_match_service.py -q -n 2`.

- the page lists the packages with their scanner and the test's scan date; only the newest list of a stream is read;
- `?environment_id=` narrows it, a foreign environment id is ignored, an environment with no list is "no inventory"
  and is never shown as an empty table;
- the open finding count compares the finding's report spelling by `component_key` inside the row's ecosystem, in the
  same environment, and leaves out decided findings;
- paging, the 404 and login redirect, and the project page's header button.
"""
import os
import re
import sys
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import DC, SBOM, TRIVY, InventoryBase


class ComponentPagesBase(InventoryBase):

    def client(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 's01_admin'
            sess['_fresh'] = True
        return client

    def second_environment(self):
        """An environment of project one that never holds a list; removed again in tearDown."""
        from models.native import NativeEnvironment
        env = NativeEnvironment(name='Second', product_id=self.project1)
        self.db.session.add(env)
        self.db.session.commit()
        self.extra_environments.append(env.id)
        return env.id

    def setUp(self):
        super().setUp()
        self.extra_environments = []

    def tearDown(self):
        from sqlalchemy import text
        self.db.session.rollback()
        for env_id in self.extra_environments:
            self.db.session.execute(text('DELETE FROM n_environment WHERE id = :i'), {'i': env_id})
        self.db.session.commit()
        super().tearDown()

    def page(self, project_id=None, **query):
        return self.client().get(f'/project/{project_id or self.project1}/components', query_string=query)

    def components(self, **kwargs):
        from services.component_inventory_service import environment_components
        return environment_components(self.db.session, kwargs.pop('project_id', self.project1), **kwargs)


class ServiceTest(ComponentPagesBase):

    def test_a_row_carries_its_scanner_and_the_scan_date_of_its_list(self):
        day = date.today() - timedelta(days=3)
        self.scan([('npm', '', 'left-pad', '1.1.0')], scan_date=day)
        data = self.components()
        (row,) = data['rows']
        self.assertEqual((row['package'], row['name'], row['version'], row['ecosystem']),
                         ('left-pad', 'left-pad', '1.1.0', 'npm'))
        self.assertEqual((row['scanners'], row['scan_date'], row['environment_id']), ([DC], day, self.env1))
        self.assertEqual((data['total'], data['page'], data['pages']), (1, 1, 1))

    def test_only_the_newest_list_of_a_stream_is_read(self):
        self.scan([('npm', '', 'old-pkg', '1.0.0')], scan_date=date.today() - timedelta(days=9))
        self.scan([('npm', '', 'new-pkg', '2.0.0')], scan_date=date.today())
        self.assertEqual([r['package'] for r in self.components()['rows']], ['new-pkg'])

    def test_two_streams_listing_a_package_version_give_one_row_naming_both_scanners(self):
        self.scan([('npm', '', 'left-pad', '1.1.0')], title='dc-report')
        self.scan([('npm', '', 'left-pad', '1.1.0')], title='trivy-report', tool=TRIVY)
        data = self.components()
        (row,) = data['rows']
        self.assertEqual((row['scanners'], data['total']), (sorted([DC, TRIVY]), 1))

    def test_three_scanners_on_one_package_version_are_one_row_with_the_newest_date_and_one_finding_count(self):
        newest = date.today() - timedelta(days=1)
        self.scan([('pypi', '', 'apscheduler', '3.11.2')], tool=TRIVY, scan_date=newest - timedelta(days=4))
        self.scan([('pypi', '', 'apscheduler', '3.11.2')], tool=DC, scan_date=newest)
        self.scan([('pypi', '', 'apscheduler', '3.11.2')], tool=SBOM, scan_date=newest - timedelta(days=2))
        self.scanner_finding('CVE-2025-0001', 'apscheduler', '3.11.2')
        self.scanner_finding('CVE-2025-0002', 'apscheduler', '3.11.2', title='other')
        data = self.components()
        (row,) = data['rows']
        self.assertEqual((data['total'], data['pages']), (1, 1))
        self.assertEqual(row['scanners'], sorted([DC, TRIVY, SBOM]))
        self.assertEqual((row['scan_date'], row['open_findings']), (newest, 2))
        self.assertEqual((row['package'], row['version'], row['ecosystem']), ('apscheduler', '3.11.2', 'pypi'))

    def test_different_versions_of_one_package_are_separate_rows_each_with_its_own_scanners(self):
        self.scan([('npm', '', 'left-pad', '1.1.0')], tool=DC)
        self.scan([('npm', '', 'left-pad', '1.1.0'), ('npm', '', 'left-pad', '1.2.0')], tool=TRIVY)
        rows = self.components()['rows']
        self.assertEqual([(r['version'], r['scanners']) for r in rows],
                         [('1.1.0', sorted([DC, TRIVY])), ('1.2.0', [TRIVY])])

    def test_the_page_shows_a_package_version_once_with_its_scanners(self):
        self.scan([('npm', '', 'left-pad', '1.1.0')], tool=DC)
        self.scan([('npm', '', 'left-pad', '1.1.0')], tool=TRIVY)
        html = self.page().get_data(as_text=True)
        self.assertEqual(html.count('data-component-row'), 1)
        self.assertIn(', '.join(sorted([DC, TRIVY])), html)

    def test_another_projects_packages_are_not_read(self):
        self.scan([('npm', '', 'mine', '1.0.0')], env=self.env1)
        self.scan([('npm', '', 'theirs', '1.0.0')], env=self.env2)
        self.assertEqual([r['package'] for r in self.components()['rows']], ['mine'])
        self.assertEqual([r['package'] for r in self.components(project_id=self.project2)['rows']], ['theirs'])

    def test_the_environment_scope_narrows_and_names_environments_without_a_list(self):
        second = self.second_environment()
        self.scan([('npm', '', 'left-pad', '1.1.0')], env=self.env1)
        whole = self.components()
        self.assertEqual([i for i, _n in whole['without_list']], [second])
        self.assertEqual(len(whole['rows']), 1)
        none = self.components(environment_id=second)
        self.assertEqual((none['rows'], none['total']), ([], 0))
        self.assertEqual([i for i, _n in none['without_list']], [second])
        one = self.components(environment_id=self.env1)
        self.assertEqual((one['without_list'], len(one['rows'])), ([], 1))

    def test_a_project_with_no_list_at_all_has_no_rows_and_every_environment_unlisted(self):
        data = self.components()
        self.assertEqual(data['rows'], [])
        self.assertEqual([i for i, _n in data['without_list']], [self.env1])

    def test_paging_is_by_page_size_and_a_page_past_the_end_is_the_last(self):
        self.scan([('npm', '', f'pkg-{i}', '1.0.0') for i in range(7)])
        with patch('services.component_inventory_service.PAGE_SIZE', 3):
            first = self.components()
            self.assertEqual((first['pages'], first['total'], len(first['rows'])), (3, 7, 3))
            self.assertEqual([r['package'] for r in first['rows']], ['pkg-0', 'pkg-1', 'pkg-2'])
            last = self.components(page=99)
            self.assertEqual((last['page'], [r['package'] for r in last['rows']]), (3, ['pkg-6']))
            self.assertEqual(self.components(page='junk')['page'], 1)

    def test_paging_counts_package_versions_not_the_lists_that_name_them(self):
        packages = [('npm', '', f'pkg-{i}', '1.0.0') for i in range(5)]
        self.scan(packages, tool=DC)
        self.scan(packages, tool=TRIVY)
        self.scan(packages, tool=SBOM)
        with patch('services.component_inventory_service.PAGE_SIZE', 2):
            first = self.components()
            self.assertEqual((first['total'], first['pages'], len(first['rows'])), (5, 3, 2))
            self.assertEqual([r['package'] for r in self.components(page=3)['rows']], ['pkg-4'])


class OpenFindingCountTest(ComponentPagesBase):

    def count(self, rows, **match):
        (row,) = [r for r in rows if all(r[k] == v for k, v in match.items())]
        return row['open_findings']

    def test_the_count_is_the_environments_open_findings_on_that_package_and_version(self):
        self.scan([('maven', 'org.apache', 'log4j-core', '2.14.1'), ('maven', 'org.apache', 'log4j-core', '2.17.1'),
                   ('npm', '', 'left-pad', '1.1.0')])
        self.scanner_finding('CVE-2021-44228', 'org.apache:log4j-core', '2.14.1')
        self.scanner_finding('CVE-2021-45046', 'org.apache:log4j-core', '2.14.1', title='other')
        self.scanner_finding('CVE-2021-45105', 'org.apache:log4j-core', '2.14.1', title='third', risk_accepted=True)
        self.scanner_finding('CVE-2021-44832', 'org.apache:log4j-core', '2.14.1', title='fourth', false_p=True)
        self.scanner_finding('CVE-2019-0001', 'org.apache:log4j-core', '2.17.1', title='fifth', active=False)
        rows = self.components()['rows']
        self.assertEqual(self.count(rows, version='2.14.1'), 2)
        self.assertEqual(self.count(rows, version='2.17.1'), 0)
        self.assertEqual(self.count(rows, package='left-pad'), 0)

    def test_the_report_spelling_matches_by_key_inside_the_ecosystem_only(self):
        self.scan([('pypi', '', 'foo-bar', '1.0.0'), ('npm', '', 'foo-bar', '1.0.0')])
        self.scanner_finding('CVE-2024-0100', 'Foo_Bar', '1.0.0')
        rows = self.components()['rows']
        self.assertEqual(self.count(rows, ecosystem='pypi'), 1)
        self.assertEqual(self.count(rows, ecosystem='npm'), 0)

    def test_a_finding_of_another_environment_is_not_counted(self):
        self.scan([('npm', '', 'left-pad', '1.1.0')], env=self.env1)
        self.scanner_finding('CVE-2024-0200', 'left-pad', '1.1.0', env=self.env2)
        self.assertEqual(self.components()['rows'][0]['open_findings'], 0)
        self.scanner_finding('CVE-2024-0201', 'left-pad', '1.1.0', env=self.env1)
        self.assertEqual(self.components()['rows'][0]['open_findings'], 1)


class PageTest(ComponentPagesBase):

    def rows_in(self, html):
        return re.findall(r'data-component-row data-package="([^"]*)" data-version="([^"]*)" '
                          r'data-environment-id="(\d+)"', html)

    def test_the_page_lists_packages_with_scanner_open_findings_and_a_link_back(self):
        self.scan([('maven', 'org.apache', 'log4j-core', '2.14.1')])
        self.scanner_finding('CVE-2021-44228', 'org.apache:log4j-core', '2.14.1')
        response = self.page()
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertEqual(self.rows_in(html), [('org.apache:log4j-core', '2.14.1', str(self.env1))])
        self.assertIn(DC, html)
        self.assertIn('data-open-findings="1"', html)
        self.assertIn(f'href="/project/{self.project1}"', html)
        self.assertNotIn('data-no-inventory', html)

    def test_an_environment_without_a_list_says_no_inventory_and_shows_no_table(self):
        second = self.second_environment()
        self.scan([('npm', '', 'left-pad', '1.1.0')])
        html = self.page(environment_id=second).get_data(as_text=True)
        self.assertIn('data-no-inventory', html)
        self.assertEqual(self.rows_in(html), [])

    def test_the_whole_project_names_the_environments_that_have_no_list(self):
        second = self.second_environment()
        self.scan([('npm', '', 'left-pad', '1.1.0')])
        html = self.page().get_data(as_text=True)
        self.assertIn('data-status-band="components-no-inventory"', html)
        self.assertIn(f'environment_id={second}', html)
        self.assertEqual(len(self.rows_in(html)), 1)

    def test_a_project_with_no_list_at_all_says_no_inventory(self):
        html = self.page().get_data(as_text=True)
        self.assertIn('data-no-inventory', html)
        self.assertNotIn('data-component-row', html)

    def test_an_environment_of_another_project_is_ignored(self):
        self.scan([('npm', '', 'mine', '1.0.0')], env=self.env1)
        self.scan([('npm', '', 'theirs', '1.0.0')], env=self.env2)
        html = self.page(environment_id=self.env2).get_data(as_text=True)
        self.assertEqual([r[0] for r in self.rows_in(html)], ['mine'])
        self.assertNotIn(f'data-environment-id="{self.env2}"', html)

    def test_the_selected_environment_drops_the_environment_column(self):
        self.scan([('npm', '', 'left-pad', '1.1.0')])
        whole = self.page().get_data(as_text=True)
        scoped = self.page(environment_id=self.env1).get_data(as_text=True)
        self.assertEqual(whole.count('<th scope="col">Environment</th>'), 1)
        self.assertEqual(scoped.count('<th scope="col">Environment</th>'), 0)
        self.assertEqual(len(self.rows_in(scoped)), 1)

    def test_a_signed_out_visitor_is_sent_to_sign_in(self):
        response = self.app.test_client().get(f'/project/{self.project1}/components')
        self.assertEqual(response.status_code, 302)
        self.assertNotIn('/components', response.headers['Location'].split('?')[0])

    def test_an_unknown_project_is_a_404(self):
        self.assertEqual(self.page(project_id=999999).status_code, 404)

    def test_the_project_page_header_links_here_and_carries_the_environment(self):
        self.scan([('npm', '', 'left-pad', '1.1.0')])
        html = self.client().get(f'/project/{self.project1}', query_string={'environment_id': self.env1}) \
            .get_data(as_text=True)
        self.assertIn('data-project-components-link', html)
        self.assertIn(f'/project/{self.project1}/components?environment_id={self.env1}', html)


class OsAndRuntimeRowsTest(ComponentPagesBase):
    """INV-06 part 4: OS packages and JDKs on the project's Components page; the distribution row is the OS."""

    ROWS = [('amazon:2023', '', 'glibc', '2.34-1.amzn2023'), ('amazon:2023', '', 'bash', '5.2.15-1.amzn2023'),
            ('jdk', '', 'corretto', '21.0.12'), ('os', '', 'amazon', '2023'), ('npm', '', 'left-pad', '1.1.0')]

    def test_the_rows_carry_their_ecosystem_and_the_distribution_row_is_not_one_of_them(self):
        self.scan(self.ROWS)
        data = self.components()
        self.assertEqual(sorted((r['ecosystem'], r['package']) for r in data['rows']),
                         [('amazon:2023', 'bash'), ('amazon:2023', 'glibc'), ('jdk', 'corretto'),
                          ('npm', 'left-pad')])
        self.assertEqual(data['total'], 4, 'the distribution row is not counted as a package')
        self.assertEqual(data['os'], {self.env1: ['amazon 2023']})
        self.assertEqual(data['ecosystems'], [('amazon:2023', 2), ('jdk', 1), ('npm', 1)])

    def test_an_ecosystem_narrows_rows_and_total_but_not_the_choices_or_the_os(self):
        self.scan(self.ROWS)
        data = self.components(ecosystem='amazon:2023')
        self.assertEqual(sorted(r['package'] for r in data['rows']), ['bash', 'glibc'])
        self.assertEqual((data['total'], data['ecosystem']), (2, 'amazon:2023'))
        self.assertEqual(len(data['ecosystems']), 3)
        self.assertEqual(data['os'], {self.env1: ['amazon 2023']})
        none = self.components(ecosystem='alpine:v3.20')
        self.assertEqual((none['rows'], none['total']), ([], 0))

    def test_an_open_finding_on_an_os_package_is_counted_on_its_row(self):
        self.scan(self.ROWS, tool=TRIVY)
        self.scanner_finding('CVE-2025-1', 'glibc', '2.34-1.amzn2023', tool=TRIVY)
        rows = {r['package']: r['open_findings'] for r in self.components()['rows']}
        self.assertEqual(rows['glibc'], 1)
        self.assertEqual(rows['bash'], 0)
        self.assertEqual(rows['corretto'], 0)

    def test_the_page_shows_the_os_once_the_ecosystem_with_a_runtime_badge_and_the_filter(self):
        self.scan(self.ROWS)
        html = self.page().get_data(as_text=True)
        self.assertIn('data-environment-os', html)
        self.assertIn('amazon 2023', html)
        self.assertEqual(html.count('data-runtime-badge'), 1)
        self.assertIn('<option value="amazon:2023"', html)
        self.assertNotIn('<option value="os"', html)
        self.assertEqual(len(re.findall(r'data-component-row ', html)), 4)
        filtered = self.page(eco='jdk').get_data(as_text=True)
        self.assertEqual(len(re.findall(r'data-component-row ', filtered)), 1)
        self.assertIn('<option value="jdk" selected', filtered)

    def test_an_ecosystem_the_scope_does_not_hold_says_so_and_keeps_the_filter(self):
        self.scan(self.ROWS)
        html = self.page(eco='alpine:v3.20').get_data(as_text=True)
        self.assertIn('data-no-ecosystem-match', html)
        self.assertNotIn('data-no-inventory>', html)
        self.assertEqual(self.page(eco='nonsense').status_code, 200)

    def test_with_several_environments_each_one_names_its_os_under_its_name(self):
        from sqlalchemy import text
        second = self.second_environment()
        try:
            self.scan(self.ROWS, env=self.env1)
            self.scan([('ubuntu:22.04:lts', '', 'libc6', '2.35-0ubuntu3.8'), ('os', '', 'ubuntu', '22.04')],
                      env=second)
            html = self.page().get_data(as_text=True)
            self.assertNotIn('data-environment-os>', html)
            self.assertIn('data-environment-os-cell', html)
            self.assertEqual(self.components()['os'], {self.env1: ['amazon 2023'], second: ['ubuntu 22.04']})
        finally:
            # tearDown removes the environment; a test of it (and its list, by cascade) must go first.
            self.db.session.rollback()
            self.db.session.execute(text('DELETE FROM n_test WHERE environment_id = :i'), {'i': second})
            self.db.session.commit()
