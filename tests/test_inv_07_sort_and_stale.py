"""INV-07: the Components pages sort by open findings, and a stale stream's list is not shown.

Plan: internal plan INV-07. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_07_sort_and_stale.py tests/test_inv_01_component_budget.py
tests/test_inv_01_component_pages.py -q -n 2`.

- the project page and the search order rows by open findings (most first), then package, version and environment,
  in SQL, so the order holds across pages; the SQL count equals `open_finding_counts`' (the Python rule) on every row;
- a stream whose newest list is older than `scan_stream_service.DEFAULT_STALE_DAYS` is hidden from every display
  reader (project page and its band and SBOM menu, search, CSV, overview, coverage gap, SBOM exports) and the 30th day
  is still fresh;
- Inventory Watch (`inventory_match_service.evaluate`) and the default readers still see the stale list.
"""
import os
import sys
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import DC, SBOM, TRIVY, InventoryBase


def days_ago(n):
    return date.today() - timedelta(days=n)


class Inv07Base(InventoryBase):

    def client(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 's01_admin'
            sess['_fresh'] = True
        return client

    def components(self, **kwargs):
        from services.component_inventory_service import environment_components
        return environment_components(self.db.session, kwargs.pop('project_id', self.project1), **kwargs)

    def search(self, name, **kwargs):
        from services.component_inventory_service import search
        return search(self.db.session, name=name, **kwargs)


class SortTest(Inv07Base):

    def test_the_project_page_sorts_by_open_findings_across_pages(self):
        self.scan([('npm', '', f'pkg-{i}', '1.0.0') for i in range(5)])
        self.scanner_finding('CVE-2024-0001', 'pkg-3', '1.0.0')
        self.scanner_finding('CVE-2024-0002', 'pkg-3', '1.0.0', title='other')
        self.scanner_finding('CVE-2024-0003', 'pkg-1', '1.0.0')
        with patch('services.component_inventory_service.PAGE_SIZE', 2):
            pages = [self.components(page=n) for n in (1, 2, 3)]
        self.assertEqual([[r['package'] for r in p['rows']] for p in pages],
                         [['pkg-3', 'pkg-1'], ['pkg-0', 'pkg-2'], ['pkg-4']])
        self.assertEqual([r['open_findings'] for r in pages[0]['rows']], [2, 1])
        self.assertTrue(all(type(r['open_findings']) is int for p in pages for r in p['rows']))

    def test_ties_keep_package_version_environment_order(self):
        self.scan([('npm', '', 'b-pkg', '2.0.0'), ('npm', '', 'b-pkg', '1.0.0'), ('npm', '', 'a-pkg', '1.0.0')])
        self.assertEqual([(r['package'], r['version']) for r in self.components()['rows']],
                         [('a-pkg', '1.0.0'), ('b-pkg', '1.0.0'), ('b-pkg', '2.0.0')])

    def test_the_sql_count_is_the_python_count_on_every_row(self):
        from services.component_inventory_service import open_finding_counts
        self.scan([('pypi', '', 'Foo_Bar', '1.0.0'), ('maven', 'org.apache', 'log4j-core', '2.14.1'),
                   ('npm', '@scope', 'Pkg', '1.0.0'), ('npm', '', 'plain', '1.0.0'), ('npm', '', 'plain', '2.0.0'),
                   ('npm', '', 'quiet', '1.0.0')])
        self.scanner_finding('CVE-2024-0100', 'foo-bar', '1.0.0')
        self.scanner_finding('CVE-2024-0101', 'Foo.Bar', '1.0.0', title='other')
        self.scanner_finding('CVE-2024-0102', 'org.apache:log4j-core', '2.14.1')
        self.scanner_finding('CVE-2024-0103', 'org.apache:log4j-core', '2.14.1', title='other', risk_accepted=True)
        self.scanner_finding('CVE-2024-0104', '@Scope/Pkg', '1.0.0')
        self.scanner_finding('CVE-2024-0105', 'plain', '2.0.0')
        self.scanner_finding('CVE-2024-0106', 'plain', '2.0.0', env=self.env2)
        rows = self.components()['rows']
        python = open_finding_counts(self.db.session, rows)
        self.assertEqual([r['open_findings'] for r in rows], [python[i] for i in range(len(rows))])
        by_package = {(r['package'], r['version']): r['open_findings'] for r in rows}
        self.assertEqual(by_package[('foo-bar', '1.0.0')], 2)
        self.assertEqual(by_package[('org.apache:log4j-core', '2.14.1')], 1)
        self.assertEqual(by_package[('@scope/pkg', '1.0.0')], 1)
        self.assertEqual(by_package[('plain', '2.0.0')], 1)
        self.assertEqual(by_package[('plain', '1.0.0')], 0)
        self.assertEqual(rows[0]['package'], 'foo-bar')

    def seed_search(self):
        self.scan([('npm', '', 'liba', '1.0.0'), ('npm', '', 'libb', '1.0.0'), ('npm', '', 'libc', '1.0.0')])
        self.scan([('npm', '', 'liba', '1.0.0')], env=self.env2)
        self.scanner_finding('CVE-2024-0201', 'liba', '1.0.0')
        self.scanner_finding('CVE-2024-0202', 'liba', '1.0.0', title='other')
        self.scanner_finding('CVE-2024-0203', 'libc', '1.0.0')

    def test_the_search_sorts_by_open_findings_across_pages(self):
        self.seed_search()
        expected = [('liba', self.env1, 2), ('libc', self.env1, 1), ('liba', self.env2, 0), ('libb', self.env1, 0)]
        whole = self.search('lib')
        self.assertEqual([(r['package'], r['environment_id'], r['open_findings']) for r in whole['rows']], expected)
        paged = [self.search('lib', page=n, page_size=2) for n in (1, 2)]
        self.assertEqual([(r['package'], r['environment_id'], r['open_findings'])
                          for p in paged for r in p['rows']], expected)
        ranged = self.search('lib', ecosystem='npm', version_spec='>= 0.1.0')
        self.assertEqual([(r['package'], r['environment_id']) for r in ranged['rows']],
                         [(p, e) for p, e, _n in expected])

    def test_the_csv_keeps_the_sorted_order(self):
        self.seed_search()
        text = self.client().get('/components/export.csv', query_string={'q': 'lib'}).get_data(as_text=True)
        names = [line.split(',')[3] for line in text.splitlines()[1:]]
        self.assertEqual(names, ['liba', 'libc', 'liba', 'libb'])
        page = self.client().get('/components/search', query_string={'q': 'lib'}).get_data(as_text=True)
        self.assertIn('data-open-findings="2"', page)


class StaleBase(Inv07Base):
    """Environment one: a fresh Dependency-Check stream, a fresh second Trivy stream and a Trivy stream whose newest
    list is 40 days old. Environment two (project two): only a stale stream."""

    def setUp(self):
        super().setUp()
        self.fresh = self.scan([('npm', '', 'fresh-pkg', '1.0.0')], title='dc-fresh')
        self.second = self.scan([('npm', '', 'second-pkg', '1.0.0')], title='trivy-second', tool=TRIVY)
        self.stale = self.scan([('npm', '', 'gone-pkg', '1.0.0')], title='trivy-old', tool=TRIVY,
                               scan_date=days_ago(40))
        self.only_stale = self.scan([('npm', '', 'stale-only', '1.0.0')], env=self.env2, title='sbom-old', tool=SBOM,
                                    scan_date=days_ago(45))


class StaleReadersTest(StaleBase):

    def test_the_boundary_day_is_fresh(self):
        from services.scan_component_service import current_list_tests
        edge = self.scan([('npm', '', 'edge-pkg', '1.0.0')], title='edge', scan_date=days_ago(30))
        over = self.scan([('npm', '', 'over-pkg', '1.0.0')], title='over', scan_date=days_ago(31))
        tests = current_list_tests(self.db.session, [self.env1], include_stale=False)[self.env1]
        self.assertIn(edge.id, tests)
        self.assertNotIn(over.id, tests)
        self.assertNotIn(self.stale.id, tests)

    def test_the_default_readers_still_see_the_stale_list(self):
        from services.scan_component_service import current_list_tests, current_streams
        every = current_list_tests(self.db.session, [self.env1])[self.env1]
        self.assertEqual(sorted(every), sorted([self.fresh.id, self.second.id, self.stale.id]))
        self.assertIn(self.stale.id, [row[0] for row in current_streams(self.db.session, [self.env1])[self.env1]])
        self.assertNotIn(self.stale.id,
                         [row[0] for row in current_streams(self.db.session, [self.env1], include_stale=False)[self.env1]])

    def test_inventory_watch_keeps_evaluating_stale_lists(self):
        self.advisory('GHSA-0007-0001', 'CVE-2024-0701', 'npm', 'gone-pkg')
        self.advisory('GHSA-0007-0002', 'CVE-2024-0702', 'npm', 'fresh-pkg')
        targets = self.targets()
        by_cve = {t['cve']: t for t in targets.values()}
        self.assertIn('CVE-2024-0701', by_cve, 'Inventory Watch lost the stale list')
        self.assertTrue(by_cve['CVE-2024-0701']['stale'])
        self.assertEqual(by_cve['CVE-2024-0701']['reason'], 'inventory_stale')
        self.assertFalse(by_cve['CVE-2024-0702']['stale'])
        self.assertEqual(self.inv.evaluate(self.db.session)['counts']['lists'], 4)

    def test_the_project_page_hides_the_stale_stream_and_says_so(self):
        data = self.components()
        self.assertEqual(sorted(r['package'] for r in data['rows']), ['fresh-pkg', 'second-pkg'])
        self.assertEqual([(s['scanner'], s['title']) for s in data['stale_streams']], [(TRIVY, 'trivy-old')])
        self.assertEqual(data['stale_streams'][0]['last_upload'], days_ago(40))
        self.assertEqual(data['stale_days'], 30)
        self.assertEqual(self.components(project_id=self.project2)['without_list'], [(self.env2, 'Main')])
        html = self.client().get(f'/project/{self.project1}/components').get_data(as_text=True)
        self.assertIn('data-status-band="components-stale-streams"', html)
        self.assertIn('1 scan stream has not uploaded for more than 30 days; its packages are not shown.', html)
        self.assertIn('trivy-old', html)
        self.assertNotIn('gone-pkg', html)
        self.assertIn('fresh-pkg', html)

    def test_the_sbom_menu_does_not_offer_the_stale_stream(self):
        html = self.client().get(f'/project/{self.project1}/components').get_data(as_text=True)
        self.assertIn(f'data-sbom-stream="{self.fresh.id}"', html)
        self.assertIn(f'data-sbom-stream="{self.second.id}"', html)
        self.assertNotIn(f'data-sbom-stream="{self.stale.id}"', html)

    def test_a_project_with_only_a_stale_stream_has_no_current_inventory(self):
        html = self.client().get(f'/project/{self.project2}/components').get_data(as_text=True)
        self.assertIn('data-no-inventory', html)
        self.assertIn('data-status-band="components-stale-streams"', html)
        self.assertNotIn('stale-only', html)
        self.assertNotIn('data-component-row', html)

    def test_no_stale_stream_no_band(self):
        self.db.session.delete(self.stale)
        self.db.session.commit()
        html = self.client().get(f'/project/{self.project1}/components').get_data(as_text=True)
        self.assertNotIn('components-stale-streams', html)

    def test_the_search_and_the_csv_do_not_read_the_stale_list(self):
        self.assertEqual(self.search('gone')['rows'], [])
        self.assertEqual([r['package'] for r in self.search('fresh')['rows']], ['fresh-pkg'])
        csv_text = self.client().get('/components/export.csv', query_string={'q': 'gone-pkg'}).get_data(as_text=True)
        self.assertNotIn('gone-pkg', csv_text)
        self.assertNotIn('stale-only', self.client().get('/components/export.csv', query_string={'q': 'stale'}).get_data(as_text=True))
        csv_text = self.client().get('/components/export.csv', query_string={'q': 'fresh'}).get_data(as_text=True)
        self.assertIn('fresh-pkg', csv_text)
        page = self.client().get('/components/search', query_string={'q': 'gone'}).get_data(as_text=True)
        self.assertNotIn('data-component-row', page)

    def test_the_overview_does_not_read_the_stale_list(self):
        from services.component_inventory_service import overview
        data = overview(self.db.session)
        self.assertEqual(sorted(r['package'] for r in data['rows']), ['fresh-pkg', 'second-pkg'])
        self.assertEqual(data['tiles']['packages'], 2)
        self.assertEqual((data['tiles']['environments_with'], data['tiles']['environments_without']), (1, 1))

    def test_the_coverage_gap_names_an_environment_with_only_stale_lists(self):
        from models.native import NativeTest
        from services.component_inventory_service import coverage_gap
        # Environment two: a recent Dependency-Check scan that listed nothing, next to its stale list.
        self.db.session.add(NativeTest(environment_id=self.env2, scan_tool_id=self.tools[DC], title='gap',
                                       scan_date=days_ago(1)))
        self.db.session.commit()
        rows = coverage_gap(self.db.session)
        self.assertEqual([r['environment_id'] for r in rows], [self.env2])
        self.assertTrue(rows[0]['has_stale_list'])
        self.assertEqual(rows[0]['last_list'], days_ago(45))
        html = self.client().get('/components/coverage').get_data(as_text=True)
        self.assertIn('data-stale-list', html)
        self.assertIn('not shown', html)

    def test_a_fresh_list_keeps_the_environment_out_of_the_coverage_gap(self):
        from models.native import NativeTest
        from services.component_inventory_service import coverage_gap
        self.db.session.add(NativeTest(environment_id=self.env1, scan_tool_id=self.tools[DC], title='gap',
                                       scan_date=days_ago(1)))
        self.db.session.commit()
        self.assertEqual(coverage_gap(self.db.session), [])

    def test_the_sbom_exports_leave_the_stale_stream_out(self):
        from services.cyclonedx_export_service import StreamIsStale, build_bom
        names = sorted(c['name'] for c in build_bom(self.db.session, self.env1, include_vex=False)['components'])
        self.assertEqual(names, ['fresh-pkg', 'second-pkg'])
        self.assertEqual(build_bom(self.db.session, self.env2, include_vex=False)['components'], [])
        with self.assertRaises(StreamIsStale):
            build_bom(self.db.session, self.env1, include_vex=False, stream_test_id=self.stale.id)
        fresh = build_bom(self.db.session, self.env1, include_vex=False, stream_test_id=self.fresh.id)
        self.assertEqual([c['name'] for c in fresh['components']], ['fresh-pkg'])
        response = self.client().get(
            f'/project/{self.project1}/environments/{self.env1}/streams/{self.stale.id}/sbom.cdx.json')
        self.assertEqual(response.status_code, 404)
        self.assertIn('not offered', response.get_json()['detail'])
