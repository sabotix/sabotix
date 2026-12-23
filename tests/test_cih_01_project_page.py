"""CIH-01 part 2: the project page `/project/<id>/uploads`, the warning column, the CSV and its audit row, the
bound, and the links from the Job Health card, the Operations page, Scan coverage and the project page
(internal plan CIH-01)."""
import csv
import io
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.cih_support import DC, GITLEAKS, TRIVY, CihBase


def shown(html, attribute):
    return re.findall(rf'<tr data-cih-row[^>]*{attribute}="([^"]*)"', html)


class ProjectUploadsPageTest(CihBase):

    def url(self, project=None, **query):
        base = f'/project/{project or self.project1}/uploads'
        return base + ('?' + '&'.join(f'{k}={v}' for k, v in query.items()) if query else '')

    def get(self, user, project=None, **query):
        return self.client(user).get(self.url(project, **query))

    def test_the_project_page_lists_only_its_own_rows(self):
        self.imported(GITLEAKS, 1)
        self.imported(TRIVY, 12, env=self.env2)
        self.refused(DC, project=self.project2, env=self.env2)
        response = self.get('cih_admin')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertEqual(shown(html, 'data-project-id'), [str(self.project1)])
        self.assertIn('cih-one', html)
        self.assertNotIn('cih-two', html)

    def test_the_project_owner_opens_it_and_so_does_the_viewer_baseline(self):
        self.imported(GITLEAKS, 1)
        self.assertEqual(self.get('cih_owner').status_code, 200)
        # The plan's rule is `require_product_access('viewer')`, and every signed-in user is a viewer of a project
        # without a grant of theirs (access_service.get_project_access_level, the baseline): the same answer as the
        # project page and its Licences and Upgrade plan sub-pages. The installation-wide list is the scoped one.
        self.assertEqual(self.get('cih_owner', project=self.project2).status_code, 200)
        self.assertEqual(self.get('cih_nogrant').status_code, 200)

    def test_it_needs_a_login(self):
        response = self.app.test_client().get(self.url())
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login', response.headers['Location'])

    def test_an_unknown_project_is_a_404_for_an_admin(self):
        self.assertEqual(self.get('cih_admin', project=999999).status_code, 404)

    def test_unresolved_refusals_never_show_on_a_project_page(self):
        self.imported(GITLEAKS, 1)
        self.refused(GITLEAKS, project=None, product_name='Ghost', project_name='ghost-project')
        html = self.get('cih_admin').get_data(as_text=True)
        self.assertNotIn('ghost-project', html)
        self.assertNotIn('data-cih-unresolved', html)

    def test_an_environment_of_the_project_narrows_a_foreign_one_is_ignored(self):
        self.imported(GITLEAKS, 1, env=self.env1)
        self.imported(TRIVY, 1, env=self.env1b)
        both = shown(self.get('cih_admin').get_data(as_text=True), 'data-scan-tool-id')
        self.assertEqual(len(both), 2)
        one = shown(self.get('cih_admin', environment_id=self.env1b).get_data(as_text=True), 'data-scan-tool-id')
        self.assertEqual(one, [str(self.tools[TRIVY])])
        # Another project's environment is "no environment": the whole project, and no word about the other one.
        foreign = self.get('cih_owner', environment_id=self.env2)
        self.assertEqual(len(shown(foreign.get_data(as_text=True), 'data-scan-tool-id')), 2)

    def test_a_warning_is_counted_with_its_kind_and_does_not_change_the_status(self):
        self.imported(GITLEAKS, 1)
        self.refused(GITLEAKS, days_ago=1, project=self.project1, env=self.env1, status=200,
                     code='warning:source_root', detail=None, n=4)
        self.refused(GITLEAKS, days_ago=2, project=self.project1, env=self.env1, status=200,
                     code='warning:repository_url', detail=None)
        row = self.pair(self.rows(project_ids=[self.project1]), self.project1, GITLEAKS)
        self.assertEqual(row['warnings_7d'], 5)
        self.assertEqual(row['warning_kinds'], [('repository_url', 1), ('source_root', 4)])
        self.assertEqual((row['status'], row['rejections_30d']), ('current', 0))
        html = self.get('cih_admin').get_data(as_text=True)
        self.assertIn('data-cih-warnings="5"', html)
        self.assertIn('source_root has no effect', html)
        self.assertIn('Repository address problem', html)

    def test_a_warning_older_than_the_window_is_not_counted(self):
        self.imported(GITLEAKS, 1)
        self.refused(GITLEAKS, days_ago=9, project=self.project1, status=200, code='warning:source_root',
                     detail=None)
        self.assertEqual(self.pair(self.rows(), self.project1, GITLEAKS)['warnings_7d'], 0)

    def test_a_warning_only_pair_of_a_resolved_project_is_a_row_an_unresolved_one_is_not(self):
        self.refused(TRIVY, days_ago=1, project=self.project1, status=200, code='warning:not_counted', detail=None)
        self.refused(GITLEAKS, days_ago=1, project=None, status=200, code='warning:not_counted', detail=None,
                     product_name='Ghost', project_name='ghost')
        rows = self.rows()
        row = self.pair(rows, self.project1, TRIVY)
        self.assertEqual((row['status'], row['warnings_7d'], row['rejections_30d']), ('none', 1, 0))
        self.assertEqual([r for r in rows if r['project_id'] is None], [])

    def test_a_warning_on_a_pair_that_has_a_refusal_is_not_a_refusal(self):
        self.refused(TRIVY, days_ago=1, project=self.project1)
        self.refused(TRIVY, days_ago=1, project=self.project1, status=200, code='warning:visited_urls', detail=None,
                     n=3)
        row = self.pair(self.rows(), self.project1, TRIVY)
        self.assertEqual((row['rejections_7d'], row['rejections_30d'], row['warnings_7d']), (1, 1, 3))


class UploadsCsvTest(CihBase):

    def setUp(self):
        super().setUp()
        # The class shares one schema, and every export of the tests before this one left its audit row.
        from sqlalchemy import text
        with self.db.engine.begin() as conn:
            conn.execute(text("DELETE FROM audit_log WHERE action = 'ci_upload_health_export'"))

    def fetch(self, user, **query):
        return self.client(user).get('/operations/uploads.csv', query_string=query)

    def records(self, response):
        return list(csv.reader(io.StringIO(response.get_data(as_text=True))))

    def test_the_csv_has_the_pages_rows_and_an_audit_row(self):
        from models.dashboard import AuditLog
        self.imported(GITLEAKS, 1)
        self.imported(DC, 20)
        self.refused(TRIVY, days_ago=1, project=self.project1, detail='report incomplete')
        response = self.fetch('cih_admin')
        self.assertEqual(response.status_code, 200)
        self.assertIn('text/csv', response.headers['Content-Type'])
        self.assertIn('attachment', response.headers['Content-Disposition'])
        table = self.records(response)
        from services import ci_upload_health_service as health
        self.assertEqual(tuple(table[0]), health.CSV_COLUMNS)
        self.assertEqual(len(table) - 1, len(self.rows(project_ids=None)))
        statuses = {(r[0], r[1]): r[2] for r in table[1:]}
        self.assertEqual(statuses[('cih-one', TRIVY)], 'failed')
        self.assertEqual(statuses[('cih-one', DC)], 'stale')
        self.assertEqual(statuses[('cih-one', GITLEAKS)], 'current')
        self.db.session.expire_all()
        audit = self.db.session.query(AuditLog).filter_by(action='ci_upload_health_export').all()
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0].target_type, 'upload_health')
        self.assertIn('Exported 3 CI upload health rows', audit[0].detail)

    def test_the_csv_follows_the_scope_and_the_filters(self):
        self.imported(GITLEAKS, 1)
        self.imported(GITLEAKS, 1, env=self.env2)
        owner = self.records(self.fetch('cih_owner'))
        self.assertEqual({r[0] for r in owner[1:]}, {'cih-one'})
        self.assertEqual(self.records(self.fetch('cih_nogrant')), [list(owner[0])])
        problems = self.records(self.fetch('cih_admin', problems='1'))
        self.assertEqual(problems[1:], [])
        one = self.records(self.fetch('cih_admin', product_id=self.project2))
        self.assertEqual({r[0] for r in one[1:]}, {'cih-two'})

    def test_a_cell_that_starts_like_a_formula_is_defused(self):
        self.refused('=HYPERLINK("http://x")', days_ago=1, project=self.project1)
        cells = [c for r in self.records(self.fetch('cih_admin'))[1:] for c in r]
        self.assertIn('\'=HYPERLINK("http://x")', cells)
        self.assertNotIn('=HYPERLINK("http://x")', cells)

    def test_beyond_the_row_limit_the_csv_is_refused_and_not_audited(self):
        from models.dashboard import AuditLog
        from unittest import mock
        self.imported(GITLEAKS, 1)
        self.imported(TRIVY, 1)
        with mock.patch('services.ci_upload_health_service.CSV_MAX_ROWS', 1):
            response = self.fetch('cih_admin')
        self.assertEqual(response.status_code, 413)
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='ci_upload_health_export').count(), 0)

    def test_the_csv_needs_a_login(self):
        self.assertEqual(self.app.test_client().get('/operations/uploads.csv').status_code, 302)

    def test_the_page_offers_the_csv_with_its_filters(self):
        self.imported(GITLEAKS, 1)
        html = self.client('cih_admin').get('/operations/uploads', query_string={'problems': '1'}).get_data(as_text=True)
        self.assertIn('data-cih-csv-link', html)
        self.assertIn('/operations/uploads.csv?problems=1', html)


class LinksTest(CihBase):

    def page(self, user, path):
        response = self.client(user).get(path)
        self.assertEqual(response.status_code, 200, path)
        return response.get_data(as_text=True)

    def test_job_health_card_counts_the_refusals_of_the_last_day_and_not_warnings(self):
        self.refused(GITLEAKS, days_ago=0, project=self.project1, n=3)
        self.refused(GITLEAKS, days_ago=0, project=None, n=2, product_name='Ghost', project_name='g')
        self.refused(GITLEAKS, days_ago=0, project=self.project1, status=200, code='warning:source_root',
                     detail=None, n=50)
        self.refused(GITLEAKS, days_ago=3, project=self.project1, n=9)
        html = self.page('cih_admin', '/config/job-health')
        self.assertIn('data-ci-uploads="5"', html)
        self.assertIn('/operations/uploads?problems=1', html)

    def test_job_health_card_with_no_refusals(self):
        self.assertIn('data-ci-uploads="0"', self.page('cih_admin', '/config/job-health'))

    def test_the_operations_page_links_to_the_project_scanner_view(self):
        self.assertIn('data-upload-health-link', self.page('cih_admin', '/metrics/operations'))

    def test_scan_coverage_links_to_it(self):
        self.assertIn('data-coverage-uploads-link', self.page('cih_admin', '/config/scan-coverage'))

    def test_the_project_page_links_to_its_upload_health(self):
        self.imported(GITLEAKS, 1)
        html = self.page('cih_admin', f'/project/{self.project1}')
        self.assertIn('data-project-upload-health-link', html)
        scan_menu = html[html.index('data-project-scan-menu'):]
        self.assertIn('data-project-upload-health-link', scan_menu[:scan_menu.index('</ul>')])
        self.assertIn('data-scan-coverage-uploads-link', html)
        self.assertIn(f'/project/{self.project1}/uploads', html)
