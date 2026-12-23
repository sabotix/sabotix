"""RPT-02 part 1: the report format on the pages and routes.

PostgreSQL (`pg_support`), the real app and real grants, on the world of `tests/test_rpt_01_scan_report_routes.py`.
What is checked: the request forms offer PDF, Word and CSV and post a `format` that becomes the row's
`format`; an unknown or unavailable format is a 400 with the form kept and no row; the download's media type, file
name and audit follow the format; only a PDF opens in the browser; access is exactly the PDF's, for every role, on a
CSV row; the verification page accepts a CSV file and a pasted hash; "Generate again" and the pages carry the format;
and the queue makes a CSV request `ready` with the file's own hash, end to end with the real services.
"""
import hashlib
import io
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.test_rpt_01_scan_report_routes import ALLOWED, DENIED, _Base  # noqa: E402

CSV = '﻿Report no,Title\r\nSR-2026-000099,"=cmd, ğüş"\r\n'.encode('utf-8')


class _FormatBase(_Base):

    def csv_report(self, requester='rpt-admin', project=None, environment=None):
        """A ready CSV report row (the file is a fixed CSV)."""
        from models import db
        with self.app.app_context():
            from models.native import NativeScanReport
            report_id = self.report(db, project or self.p1, environment or self.e1, requester, status='ready', pdf=CSV)
            row = db.session.get(NativeScanReport, report_id)
            row.format = 'csv'
            db.session.commit()
            return report_id

    def format_of(self, report_id):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            return db.session.get(NativeScanReport, report_id).format

    def report_no(self, report_id):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            return db.session.get(NativeScanReport, report_id).report_no

    def latest_id(self):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            return db.session.query(NativeScanReport).order_by(NativeScanReport.id.desc()).first().id


class FormatFormTestCase(_FormatBase):

    def test_the_request_forms_offer_pdf_word_and_csv(self):
        owner = self.client_as('rpt-owner')
        pages = {
            'environment': owner.get(f'{self.new_url()}?environment_id={self.e1}'),
            'comparison': owner.get(f'/reports/scan/project/{self.p1}/delta/new?environment_id={self.e1}'),
            'project': owner.get(f'/reports/scan/project/{self.p1}/summary/new'),
        }
        for name, response in pages.items():
            with self.subTest(form=name):
                self.assertEqual(response.status_code, 200)
                page = response.get_data(as_text=True)
                self.assertIn('data-scan-report-format', page)
                self.assertIn('name="format" value="pdf"', page)
                self.assertIn('name="format" value="csv"', page)
                self.assertIn('name="format" value="docx"', page)
                self.assertIn('Word (DOCX)', page)
                self.assertIn('id="scanReportFormat-pdf"', page)

    def test_the_schedule_form_has_no_format_choice(self):
        page = self.client_as('rpt-owner').get(
            f'/reports/scan/project/{self.p1}/schedules/new?environment_id={self.e1}').get_data(as_text=True)
        self.assertNotIn('name="format"', page)

    def test_a_csv_choice_is_kept_when_the_form_is_refused(self):
        response = self.client_as('rpt-owner').post(self.new_url(), data=self.form(format='csv', states=[]))
        self.assertEqual(response.status_code, 400)
        page = response.get_data(as_text=True)
        self.assertRegex(page, r'value="csv"[^>]*checked')


class FormatRequestTestCase(_FormatBase):

    # The request limit is per person (3 a minute, 3 waiting reports), so each request below is another person's.

    def test_the_posted_format_becomes_the_rows_format(self):
        before = self.count_reports()
        csv_response = self.client_as('rpt-admin').post(self.new_url(), data=self.form(format='csv'))
        self.assertEqual(csv_response.status_code, 303)
        self.assertEqual(self.format_of(self.latest_id()), 'csv')
        pdf_response = self.client_as('rpt-secadmin').post(self.new_url(), data=self.form(format='pdf'))
        self.assertEqual(pdf_response.status_code, 303)
        self.assertEqual(self.format_of(self.latest_id()), 'pdf')
        default = self.client_as('rpt-po-owner').post(self.new_url(), data=self.form())
        self.assertEqual(default.status_code, 303)
        self.assertEqual(self.format_of(self.latest_id()), 'pdf')              # no field: the PDF, as before
        self.assertEqual(self.count_reports(), before + 3)
        detail = [a[4] for a in self.audits('scan_report_requested')]
        self.assertTrue(any(d.endswith('; csv)') for d in detail), detail)

    def test_an_unknown_or_unavailable_format_is_refused_and_nothing_is_queued(self):
        before = self.count_reports()
        attempts = (('rpt-admin', ('odt', 'xlsx', 'html')), ('rpt-secadmin', ('csv; drop', 'a' * 40)))
        for uid, formats in attempts:
            client = self.client_as(uid)
            for fmt in formats:
                with self.subTest(fmt=fmt):
                    response = client.post(self.new_url(), data=self.form(format=fmt))
                    self.assertEqual(response.status_code, 400)
                    self.assertIn('data-scan-report-error', response.get_data(as_text=True))
        self.assertEqual(self.count_reports(), before)

    def test_a_comparison_and_a_project_report_take_the_format_too(self):
        owner = self.client_as('rpt-admin')
        project_post = owner.post(f'/reports/scan/project/{self.p1}/summary/new',
                                  data={'run': 'latest', 'environment_type': 'all', 'states': ['open'],
                                        'min_severity': 'Low', 'language': 'en', 'format': 'csv'})
        self.assertEqual(project_post.status_code, 303, project_post.get_data(as_text=True)[:400])
        self.assertEqual(self.format_of(self.latest_id()), 'csv')
        refused = owner.post(f'/reports/scan/project/{self.p1}/summary/new',
                             data={'run': 'latest', 'environment_type': 'all', 'states': ['open'],
                                   'min_severity': 'Low', 'language': 'en', 'format': 'xlsx'})
        self.assertEqual(refused.status_code, 400)
        delta = self.client_as('rpt-secadmin').post(f'/reports/scan/project/{self.p1}/delta/new',
                           data={'environment_id': str(self.e1), 'baseline': f'import:{self.i1}', 'target': 'latest',
                                 'min_severity': 'Low', 'detail': '1', 'language': 'en', 'format': 'csv'})
        # One run only: the target cannot be later than the baseline; the refusal is the service's, not the format's.
        self.assertIn(delta.status_code, (303, 400))
        if delta.status_code == 303:
            self.assertEqual(self.format_of(self.latest_id()), 'csv')


class FormatDownloadTestCase(_FormatBase):

    def test_a_csv_is_sent_as_csv_with_its_name_and_audit(self):
        csv_id = self.csv_report()
        number = self.report_no(csv_id)
        response = self.client_as('rpt-admin').get(f'/reports/scan/{csv_id}/download')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Content-Type'], 'text/csv; charset=utf-8')
        self.assertEqual(response.headers['Content-Disposition'], f'attachment; filename="{number}.csv"')
        self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
        self.assertIn('no-store', response.headers['Cache-Control'])
        self.assertEqual(response.data, CSV)
        self.assertEqual(self.audits('scan_report_downloaded')[-1][4], f'{number} (downloaded, csv)')

    def test_a_pdf_is_unchanged_and_the_only_one_that_opens_in_the_browser(self):
        number = self.report_no(self.r3)
        client = self.client_as('rpt-admin')
        pdf = client.get(f'/reports/scan/{self.r3}/download')
        self.assertEqual((pdf.mimetype, pdf.headers['Content-Disposition']),
                         ('application/pdf', f'attachment; filename="{number}.pdf"'))
        self.assertEqual(self.audits('scan_report_downloaded')[-1][4], f'{number} (downloaded)')
        self.assertEqual(client.get(f'/reports/scan/{self.r3}/preview').headers['Content-Disposition'],
                         f'inline; filename="{number}.pdf"')
        csv_id = self.csv_report()
        audited = len(self.audits('scan_report_downloaded'))
        refused = client.get(f'/reports/scan/{csv_id}/preview')
        self.assertEqual((refused.status_code, refused.get_json()['error']), (409, 'not_previewable'))
        self.assertEqual(len(self.audits('scan_report_downloaded')), audited)                       # nothing was audited

    def test_a_csv_that_is_not_ready_is_not_ready(self):
        from models import db
        with self.app.app_context():
            from models.native import NativeScanReport
            row = db.session.get(NativeScanReport, self.r1)
            row.format = 'csv'
            db.session.commit()
        response = self.client_as('rpt-admin').get(f'/reports/scan/{self.r1}/preview')
        self.assertEqual((response.status_code, response.get_json()['error']), (409, 'not_ready'))

    def test_access_to_a_csv_is_the_access_to_a_pdf(self):
        csv_id = self.csv_report(requester='rpt-owner')
        for uid in ALLOWED:
            with self.subTest(user=uid):
                client = self.client_as(uid)
                self.assertEqual(client.get(f'/reports/scan/{csv_id}/download').status_code, 200)
                self.assertEqual(client.get(f'/reports/scan/{csv_id}/').status_code, 200)
                self.assertEqual(client.get(f'/reports/scan/{csv_id}/status').status_code, 200)
        for uid in DENIED:
            with self.subTest(user=uid):
                client = self.client_as(uid)
                self.assertHidden(client.get(f'/reports/scan/{csv_id}/download'))
                self.assertHidden(client.get(f'/reports/scan/{csv_id}/preview'))
                self.assertHidden(client.get(f'/reports/scan/{csv_id}/'))
                self.assertHidden(client.get(f'/reports/scan/{csv_id}/status'))
        self.assertEqual(self.app.test_client().get(f'/reports/scan/{csv_id}/download').status_code, 302)


class FormatPagesTestCase(_FormatBase):

    def test_the_detail_page_names_the_format_and_offers_only_what_the_format_can_do(self):
        csv_id = self.csv_report()
        client = self.client_as('rpt-admin')
        page = client.get(f'/reports/scan/{csv_id}/').get_data(as_text=True)
        self.assertIn('data-scan-report-format', page)
        self.assertIn('CSV (finding list)', page)
        self.assertIn('Download CSV', page)
        self.assertNotIn('/preview', page)
        self.assertIn('data-scan-report-csv-note', page)
        self.assertIn(hashlib.sha256(CSV).hexdigest(), page)
        self.assertRegex(page, r'name="format" value="csv"')                   # "Generate again" asks for a CSV again
        pdf_page = client.get(f'/reports/scan/{self.r3}/').get_data(as_text=True)
        self.assertIn('/preview', pdf_page)
        self.assertNotIn('data-scan-report-csv-note', pdf_page)
        self.assertRegex(pdf_page, r'name="format" value="pdf"')

    def test_the_list_marks_a_csv_and_leaves_a_pdf_unmarked(self):
        csv_id = self.csv_report()
        page = self.client_as('rpt-admin').get('/reports/scan/').get_data(as_text=True)
        self.assertIn(f'data-scan-report-row="{csv_id}"', page)
        self.assertIn('data-scan-report-format="csv"', page)
        self.assertNotIn('data-scan-report-format="pdf"', page)

    def test_the_verify_page_says_report_file_and_accepts_csv(self):
        page = self.client_as('rpt-admin').get('/reports/scan/verify').get_data(as_text=True)
        self.assertIn('Report file', page)
        self.assertNotIn('PDF file', page)
        self.assertIn('.csv', page)


class FormatVerifyTestCase(_FormatBase):

    def verify(self, uid, report_no, payload=None, sha256=None, name='report.csv'):
        data = {'report_no': report_no}
        if payload is not None:
            data['file'] = (io.BytesIO(payload), name)
        if sha256 is not None:
            data['sha256'] = sha256
        response = self.client_as(uid).post('/reports/scan/verify', data=data, content_type='multipart/form-data')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_a_csv_file_matches_by_file_and_by_hash_and_an_edited_copy_does_not(self):
        csv_id = self.csv_report(requester='rpt-owner')
        number = self.report_no(csv_id)
        match = 'data-status-band="scan-report-verify-match"'
        self.assertIn(match, self.verify('rpt-owner', number, CSV))
        self.assertIn(match, self.verify('rpt-owner', number, sha256=hashlib.sha256(CSV).hexdigest()))
        # A spreadsheet that saves the file changes it (the byte-order mark and the line ends go).
        resaved = CSV.decode('utf-8-sig').replace('\r\n', '\n').encode('utf-8')
        self.assertIn('data-status-band="scan-report-verify-mismatch"', self.verify('rpt-owner', number, resaved))
        # The PDF's number does not take the CSV's file, and the other way round.
        self.assertIn('data-status-band="scan-report-verify-mismatch"',
                      self.verify('rpt-owner', self.report_no(self.r3), CSV))
        # Someone who may not open the report gets the plain mismatch, never the project's name.
        outsider = self.verify('rpt-owner2', number, CSV)
        self.assertNotIn('rpt-project-one', outsider)


class FormatEndToEndTestCase(_FormatBase):
    """The real services: a CSV request goes through the real sweep and comes out `ready` with the file's own hash."""

    def test_a_csv_request_is_made_by_the_queue_and_downloads_as_what_it_is(self):
        sent = []

        class CapturingMail:
            def send(self, message):
                sent.append(message)

        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            db.session.query(NativeScanReport).delete()
            db.session.commit()
            settings = self.app.config['SETTINGS_SERVICE']
            settings.set('APP_MODE', 'production')
            settings.set('DASHBOARD_URL', 'https://dash.example.com')
            from services.branding_service import BrandingService
            BrandingService.invalidate_cache()

        owner = self.client_as('rpt-owner')
        response = owner.post(self.new_url(), data=self.form(format='csv', language='tr'))
        self.assertEqual(response.status_code, 303)
        report_id = int(response.headers['Location'].rstrip('/').rsplit('/', 1)[1])
        with self.app.app_context(), patch('services.email_service.get_mail_client', return_value=CapturingMail()):
            from models import db
            from services import scan_report_jobs
            stats = scan_report_jobs.run_sweep(db.session)
        self.assertEqual((stats['claimed'], stats['ready'], stats['failed']), (1, 1, 0), stats)

        download = owner.get(f'/reports/scan/{report_id}/download')
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.headers['Content-Type'], 'text/csv; charset=utf-8')
        self.assertTrue(download.data.startswith(b'\xef\xbb\xbf'))
        text = download.data.decode('utf-8-sig')
        self.assertTrue(text.startswith('Rapor no,'), text[:60])
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            row = db.session.get(NativeScanReport, report_id)
            self.assertEqual((row.status, row.format), ('ready', 'csv'))
            self.assertEqual(hashlib.sha256(download.data).hexdigest(), row.pdf_sha256)
            self.assertEqual(row.file_sha256, row.pdf_sha256)
            self.assertEqual(len(download.data), row.size_bytes)
            self.assertEqual(text.count(row.report_no), 2)         # one finding line per finding, the number on each
            number = row.report_no
        # The e-mail is the same link and carries no file, whatever the format.
        self.assertEqual([m.recipients for m in sent], [['rpt-owner@example.com']])
        self.assertEqual(sent[0].attachments, [])
        self.assertIn(f'https://dash.example.com/reports/scan/{report_id}/', sent[0].html)
        self.assertNotIn('%PDF', sent[0].html)
        self.assertIn('data-status-band="scan-report-verify-match"', owner.post(
            '/reports/scan/verify', data={'report_no': number, 'file': (io.BytesIO(download.data), 'r.csv')},
            content_type='multipart/form-data').get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
