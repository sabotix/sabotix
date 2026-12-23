"""CIH-01 part 1: the Project x scanner upload health rows and the installation page
(internal plan CIH-01)."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.cih_support import DC, GITLEAKS, TRIVY, ZAP, CihBase


def shown(html, attribute):
    """The values of `attribute` (a data-* name) on the page's table rows, in order."""
    return re.findall(rf'<tr data-cih-row[^>]*{attribute}="([^"]*)"', html)


class UploadHealthRowsTest(CihBase):

    def test_last_ok_and_last_attempt_are_told_apart(self):
        self.imported(GITLEAKS, 3, 'ok')
        self.imported(GITLEAKS, 1, 'incomplete')
        row = self.pair(self.rows(), self.project1, GITLEAKS)
        self.assertEqual(row['last_attempt_status'], 'incomplete')
        self.assertLess(row['last_ok_at'], row['last_attempt_at'])
        self.assertEqual(row['imports_30d'], 2)
        self.assertEqual(row['status'], 'failed')

    def test_a_recent_ok_import_is_current(self):
        self.imported(GITLEAKS, 1, 'ok')
        row = self.pair(self.rows(), self.project1, GITLEAKS)
        self.assertEqual((row['status'], row['stale_days']), ('current', 7))

    def test_the_threshold_is_the_scanners_own(self):
        self.imported(TRIVY, 10)
        self.imported(ZAP, 10)
        rows = self.rows()
        self.assertEqual(self.pair(rows, self.project1, TRIVY)['status'], 'stale')
        self.assertEqual(self.pair(rows, self.project1, ZAP)['status'], 'current')
        self.assertEqual(self.pair(rows, self.project1, ZAP)['stale_days'], 30)

    def test_a_scanner_without_an_entry_falls_back_to_the_coverage_threshold(self):
        from models.native import NativeScanTool
        from services import ci_upload_health_service as health
        from services.coverage_service import get_freshness_threshold_days
        tool = NativeScanTool(name='Acme Scan')
        self.db.session.add(tool)
        self.db.session.commit()
        self.tools['Acme Scan'] = tool.id
        fallback = get_freshness_threshold_days()
        self.assertNotIn('Acme Scan', health.STALE_DAYS)
        self.imported('Acme Scan', fallback - 1)
        row = self.pair(self.rows(), self.project1, 'Acme Scan')
        self.assertEqual((row['stale_days'], row['status']), (fallback, 'current'))
        self.imported('Acme Scan', fallback + 1, env=self.env2)
        row = self.pair(self.rows(), self.project2, 'Acme Scan')
        self.assertEqual(row['status'], 'stale')

    def test_trivy_and_dependency_check_are_separate_rows(self):
        self.imported(TRIVY, 1)
        self.imported(DC, 20)
        rows = self.rows()
        self.assertEqual(self.pair(rows, self.project1, TRIVY)['status'], 'current')
        self.assertEqual(self.pair(rows, self.project1, DC)['status'], 'stale')

    def test_no_ok_import_is_none_and_a_legacy_one_is_not_a_failure(self):
        self.imported(GITLEAKS, 2, 'legacy')
        row = self.pair(self.rows(), self.project1, GITLEAKS)
        self.assertEqual((row['status'], row['last_ok_at']), ('none', None))

    def test_an_unknown_import_is_an_accepted_upload_and_is_current(self):
        self.imported(GITLEAKS, 1, 'unknown')
        row = self.pair(self.rows(), self.project1, GITLEAKS)
        self.assertEqual((row['status'], row['last_attempt_status']), ('current', 'unknown'))
        self.assertIsNotNone(row['last_ok_at'])
        self.assertEqual(row['last_ok_at'], row['last_attempt_at'])

    def test_an_unknown_import_older_than_the_stale_days_is_stale(self):
        self.imported(GITLEAKS, 10, 'unknown')
        row = self.pair(self.rows(), self.project1, GITLEAKS)
        self.assertEqual((row['status'], row['stale_days']), ('stale', 7))

    def test_a_format_invalid_import_after_an_unknown_one_is_failed(self):
        self.imported(GITLEAKS, 3, 'unknown')
        self.imported(GITLEAKS, 1, 'format_invalid')
        row = self.pair(self.rows(), self.project1, GITLEAKS)
        self.assertEqual(row['status'], 'failed')
        self.assertIsNotNone(row['last_ok_at'])

    def test_an_inventory_only_marker_on_the_latest_attempt_is_a_display_flag_and_changes_no_status(self):
        self.imported(GITLEAKS, 1, 'unknown', scan_metadata={'inventory_only': True, 'generator': 'syft'})
        self.imported(TRIVY, 1, 'unknown')
        self.imported(DC, 3, 'unknown', scan_metadata={'inventory_only': True})
        self.imported(DC, 1, 'ok')
        rows = self.rows()
        marked = self.pair(rows, self.project1, GITLEAKS)
        self.assertEqual((marked['status'], marked['last_attempt_status'], marked['last_attempt_inventory_only']),
                         ('current', 'unknown', True))
        plain = self.pair(rows, self.project1, TRIVY)
        self.assertEqual((plain['status'], plain['last_attempt_inventory_only']), ('current', False))
        # The flag follows the newest attempt, not an older marked one.
        self.assertFalse(self.pair(rows, self.project1, DC)['last_attempt_inventory_only'])

    def test_the_import_status_label_key_says_inventory_only_only_for_a_marked_unknown_import(self):
        from services.locale_service import enum_label, import_status_key
        marked = {'inventory_only': True}
        self.assertEqual(import_status_key('unknown', marked), 'inventory_only')
        self.assertEqual(import_status_key('unknown', None), 'unknown')
        self.assertEqual(import_status_key('unknown', {'generator': 'syft'}), 'unknown')
        self.assertEqual(import_status_key('ok', marked), 'ok')
        self.assertEqual(import_status_key('incomplete', marked), 'incomplete')
        self.assertEqual(import_status_key(None, marked), None)
        self.assertEqual(enum_label(import_status_key('unknown', marked), 'import_status'), 'inventory only')

    def test_a_failed_status_beats_stale_and_stale_beats_none(self):
        from services import ci_upload_health_service as health
        self.imported(TRIVY, 40, 'ok')
        self.imported(TRIVY, 1, 'format_invalid')
        self.imported(DC, 40, 'ok')
        self.imported(GITLEAKS, 2, 'legacy')
        self.imported(ZAP, 1, 'ok')
        rows = self.rows()
        order = [r['status'] for r in rows]
        self.assertEqual(order, sorted(order, key=health.STATUS_ORDER.get))
        self.assertEqual(order, ['failed', 'stale', 'none', 'current'])

    def test_a_refusal_after_the_last_ok_import_fails_the_pair(self):
        self.imported(GITLEAKS, 3, 'ok')
        self.refused('Gitleaks Scan', days_ago=1, project=self.project1, env=self.env1, environment='Main')
        row = self.pair(self.rows(), self.project1, GITLEAKS)
        self.assertEqual(row['status'], 'failed')
        self.assertEqual((row['rejections_7d'], row['rejections_30d']), (1, 1))
        self.assertEqual(row['last_rejection']['status'], 422)
        self.assertEqual(row['last_rejection']['code'], 'scan_validation')
        self.assertEqual(row['last_rejection']['environment'], 'Main')

    def test_a_refusal_before_the_last_ok_import_does_not_fail_it(self):
        self.refused('Gitleaks Scan', days_ago=5, project=self.project1)
        self.imported(GITLEAKS, 1, 'ok')
        row = self.pair(self.rows(), self.project1, GITLEAKS)
        self.assertEqual((row['status'], row['rejections_30d']), ('current', 1))

    def test_refusals_are_counted_in_both_windows_and_old_ones_are_left_out(self):
        self.imported(GITLEAKS, 1, 'ok')
        self.refused('Gitleaks Scan', days_ago=2, project=self.project1, n=3)
        self.refused('Gitleaks Scan', days_ago=20, project=self.project1, n=4, code='parse_error', status=400)
        self.refused('Gitleaks Scan', days_ago=45, project=self.project1, n=9)
        row = self.pair(self.rows(), self.project1, GITLEAKS)
        self.assertEqual((row['rejections_7d'], row['rejections_30d']), (3, 7))

    def test_a_warning_row_is_not_a_refusal(self):
        self.imported(GITLEAKS, 1, 'ok')
        self.refused('Gitleaks Scan', days_ago=1, project=self.project1, status=200, code='warning:source_root')
        row = self.pair(self.rows(), self.project1, GITLEAKS)
        self.assertEqual((row['rejections_30d'], row['status']), (0, 'current'))

    def test_a_sent_scan_type_is_tied_to_its_scanner_by_name_or_alias(self):
        self.imported(TRIVY, 1)
        self.refused('trivy', days_ago=1, project=self.project1)
        self.refused('TRIVY-SCAN', days_ago=1, project=self.project1)
        rows = self.rows()
        self.assertEqual(self.pair(rows, self.project1, TRIVY)['rejections_30d'], 2)
        self.assertFalse([r for r in rows if r['unknown_scanner']])

    def test_an_unknown_scan_type_is_its_own_row(self):
        self.refused('Nonesuch Scan', days_ago=1, project=self.project1)
        self.refused(None, days_ago=1, project=self.project1, code='missing_fields', status=400)
        unknown = [r for r in self.rows() if r['unknown_scanner']]
        self.assertEqual(sorted((r['scanner'] or '') for r in unknown), ['', 'Nonesuch Scan'])
        self.assertTrue(all(r['project_id'] == self.project1 and r['status'] == 'failed' for r in unknown))

    def test_a_refusal_with_no_import_is_a_row_of_the_scanner(self):
        self.refused('Gitleaks Scan', days_ago=1, project=self.project2)
        row = self.pair(self.rows(), self.project2, GITLEAKS)
        self.assertEqual((row['status'], row['last_ok_at'], row['imports_30d']), ('failed', None, 0))

    def test_unresolved_refusals_are_read_only_without_a_project_restriction(self):
        self.refused('Gitleaks Scan', days_ago=1, project=None, product_name='Ghost', project_name='ghost-api')
        self.imported(GITLEAKS, 1)
        everything = [r for r in self.rows(project_ids=None) if r['project_id'] is None]
        self.assertEqual(len(everything), 1)
        self.assertEqual(everything[0]['sent'], 'Ghost / ghost-api')
        self.assertEqual([r for r in self.rows(project_ids=[self.project1]) if r['project_id'] is None], [])

    def test_an_empty_scope_reads_nothing(self):
        from tests import sql_counter
        self.imported(GITLEAKS, 1)
        with sql_counter.statements(self.db.engine) as seen:
            self.assertEqual(self.rows(project_ids=[]), [])
        self.assertEqual(len(seen), 0)

    def test_a_scope_list_keeps_to_its_projects(self):
        self.imported(GITLEAKS, 1)
        self.imported(GITLEAKS, 1, env=self.env2)
        self.refused('Gitleaks Scan', project=self.project2)
        self.assertEqual({r['project_id'] for r in self.rows(project_ids=[self.project1])}, {self.project1})

    def test_an_environment_narrows_imports_and_refusals(self):
        self.imported(GITLEAKS, 1, env=self.env1)
        self.imported(GITLEAKS, 2, env=self.env1b)
        self.refused('Gitleaks Scan', project=self.project1, env=self.env1b)
        row = self.pair(self.rows(environment_id=self.env1b), self.project1, GITLEAKS)
        self.assertEqual((row['imports_30d'], row['rejections_30d']), (1, 1))

    def test_a_late_stream_is_counted_on_its_pair(self):
        for days in range(14, 5, -1):
            self.imported(TRIVY, days, title='nightly')
        row = self.pair(self.rows(), self.project1, TRIVY)
        self.assertEqual(row['late_streams'], 1)

    def test_filters_and_pagination(self):
        from services import ci_upload_health_service as health
        self.imported(GITLEAKS, 1)
        self.imported(TRIVY, 20)
        self.imported(GITLEAKS, 1, env=self.env2)
        rows = self.rows()
        projects, scanners = health.options(rows)
        self.assertEqual([name for _id, name in projects], ['cih-one', 'cih-two'])
        self.assertEqual([name for _id, name in scanners], [GITLEAKS, TRIVY])
        self.assertEqual(len(health.filter_rows(rows, project_id=self.project1)), 2)
        self.assertEqual(len(health.filter_rows(rows, scan_tool_id=self.tools[GITLEAKS])), 2)
        self.assertEqual([r['scanner'] for r in health.filter_rows(rows, only_problems=True)], [TRIVY])
        page = health.paginate(rows, 9, page_size=2)
        self.assertEqual((page['page'], page['pages'], page['total'], len(page['rows'])), (2, 2, 3, 1))


class UploadHealthPageTest(CihBase):

    def fill(self):
        self.imported(GITLEAKS, 1, env=self.env1)
        self.imported(TRIVY, 20, env=self.env1)
        self.imported(GITLEAKS, 1, env=self.env2)
        self.refused('Gitleaks Scan', project=self.project2, env=self.env2, token_prefix='secretpfx',
                     detail='sent <b>bold</b>')
        self.refused('Gitleaks Scan', project=None, product_name='Ghost', project_name='ghost-api')

    def get(self, user_id, **query):
        response = self.client(user_id).get('/operations/uploads', query_string=query)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_scope_is_the_grant_family(self):
        """Admin and manager see every project, an owner only the granted one, a user with no grant nothing."""
        self.fill()
        every = {str(self.project1), str(self.project2)}
        self.assertEqual(set(shown(self.get('cih_admin'), 'data-project-id')) - {''}, every)
        self.assertEqual(set(shown(self.get('cih_manager'), 'data-project-id')) - {''}, every)
        self.assertEqual(set(shown(self.get('cih_owner'), 'data-project-id')), {str(self.project1)})
        nobody = self.get('cih_nogrant')
        self.assertEqual(shown(nobody, 'data-project-id'), [])
        self.assertIn('data-no-rows', nobody)

    def test_unresolved_refusals_show_only_to_the_unrestricted_scope(self):
        self.fill()
        self.assertIn('data-cih-unresolved', self.get('cih_admin'))
        self.assertIn('Ghost / ghost-api', self.get('cih_admin'))
        for user in ('cih_owner', 'cih_nogrant'):
            self.assertNotIn('data-cih-unresolved', self.get(user))
            self.assertNotIn('Ghost', self.get(user))

    def test_a_token_and_a_stored_detail_are_never_shown_raw(self):
        self.fill()
        html = self.get('cih_admin')
        self.assertNotIn('secretpfx', html)
        self.assertNotIn('<b>bold</b>', html)
        self.assertIn('sent &lt;b&gt;bold&lt;/b&gt;', html)

    def test_the_filters_apply(self):
        self.fill()
        by_project = self.get('cih_admin', product_id=self.project2)
        self.assertEqual(set(shown(by_project, 'data-project-id')), {str(self.project2)})
        problems = self.get('cih_admin', problems='1')
        self.assertNotIn('data-status="current"', problems)
        self.assertIn('data-status="stale"', problems)
        nothing = self.get('cih_owner', product_id=self.project2)
        self.assertEqual(shown(nothing, 'data-project-id'), [])
        self.assertIn('data-no-result', nothing)

    def test_the_old_project_name_is_ignored(self):
        """ALIAS-CLEANUP-01: `project` is no longer read; `product_id` is the only Project filter."""
        self.fill()
        every = {str(self.project1), str(self.project2)}
        page = self.get('cih_admin', project=self.project2)
        self.assertEqual(set(shown(page, 'data-project-id')) - {''}, every)
        client = self.client('cih_admin')
        old = client.get('/operations/uploads.csv', query_string={'project': self.project2})
        plain = client.get('/operations/uploads.csv')
        self.assertEqual((old.status_code, plain.status_code), (200, 200))
        self.assertEqual(old.get_data(as_text=True), plain.get_data(as_text=True))
        # the two names no longer clash: product_id decides
        mixed = client.get('/operations/uploads', query_string={'product_id': self.project1, 'project': self.project2})
        self.assertEqual(mixed.status_code, 200)
        self.assertEqual(set(shown(mixed.get_data(as_text=True), 'data-project-id')), {str(self.project1)})

    def test_the_page_needs_a_login(self):
        response = self.app.test_client().get('/operations/uploads')
        self.assertIn(response.status_code, (301, 302, 401))
