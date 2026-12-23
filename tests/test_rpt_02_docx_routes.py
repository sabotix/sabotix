"""RPT-02 part 2: the Word format on the pages and routes.

PostgreSQL (`pg_support`), the real app and real grants, on the world of `tests/test_rpt_02_formats_routes.py`. What is
checked: the request forms post `format=docx` and it becomes the row's format; the download's media type, file name and
audit; only a PDF opens in the browser; access is exactly the PDF's for every role; the detail page offers the Word
download and the note about an edited copy; the verification page matches the Word file by file and by hash and an
edited copy does not match; and the queue, with the real services, makes a Word request `ready` with the file's own hash
and size, in the report's language, and fails one over the size limit for good.
"""
import hashlib
import io
import os
import sys
import unittest
import zipfile
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from docx import Document  # noqa: E402
from docx.oxml.ns import qn  # noqa: E402

from tests.test_rpt_01_scan_report_routes import ALLOWED, DENIED  # noqa: E402
from tests.test_rpt_02_formats_routes import _FormatBase  # noqa: E402

DOCX_MEDIA = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'


def make_docx(text='RPT-02 test report ğüşıöçİ'):
    document = Document()
    document.add_paragraph(text)
    out = io.BytesIO()
    document.save(out)
    return out.getvalue()


WORD = make_docx()


def body_text(payload):
    document = Document(io.BytesIO(payload))
    return '\n'.join(''.join(t.text or '' for t in p.iter(qn('w:t'))) for p in document.element.body.iter(qn('w:p')))


class _WordBase(_FormatBase):

    def docx_report(self, requester='rpt-admin', project=None, environment=None):
        """A ready Word report row (the file is a small real DOCX)."""
        from models import db
        with self.app.app_context():
            from models.native import NativeScanReport
            report_id = self.report(db, project or self.p1, environment or self.e1, requester, status='ready',
                                    pdf=WORD)
            row = db.session.get(NativeScanReport, report_id)
            row.format = 'docx'
            db.session.commit()
            return report_id


class WordRequestTestCase(_WordBase):

    def test_the_posted_format_becomes_the_rows_format_and_is_audited(self):
        response = self.client_as('rpt-admin').post(self.new_url(), data=self.form(format='docx'))
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.format_of(self.latest_id()), 'docx')
        detail = [a[4] for a in self.audits('scan_report_requested')]
        self.assertTrue(any(d.endswith('; docx)') for d in detail), detail)

    def test_the_three_request_forms_take_the_format(self):
        admin = self.client_as('rpt-admin')
        project = admin.post(f'/reports/scan/project/{self.p1}/summary/new',
                             data={'run': 'latest', 'environment_type': 'all', 'states': ['open'],
                                   'min_severity': 'Low', 'language': 'en', 'format': 'docx'})
        self.assertEqual(project.status_code, 303, project.get_data(as_text=True)[:400])
        self.assertEqual(self.format_of(self.latest_id()), 'docx')

    def test_the_schedule_form_still_has_no_format_choice(self):
        page = self.client_as('rpt-owner').get(
            f'/reports/scan/project/{self.p1}/schedules/new?environment_id={self.e1}').get_data(as_text=True)
        self.assertNotIn('name="format"', page)
        self.assertNotIn('value="docx"', page)


class WordDownloadTestCase(_WordBase):

    def test_a_word_file_is_sent_as_what_it_is_with_its_name_and_audit(self):
        report_id = self.docx_report()
        number = self.report_no(report_id)
        response = self.client_as('rpt-admin').get(f'/reports/scan/{report_id}/download')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Content-Type'], DOCX_MEDIA)
        self.assertEqual(response.headers['Content-Disposition'], f'attachment; filename="{number}.docx"')
        self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
        self.assertIn('no-store', response.headers['Cache-Control'])
        self.assertEqual(response.data, WORD)
        self.assertEqual(self.audits('scan_report_downloaded')[-1][4], f'{number} (downloaded, docx)')

    def test_a_word_file_does_not_open_in_the_browser(self):
        report_id = self.docx_report()
        audited = len(self.audits('scan_report_downloaded'))
        refused = self.client_as('rpt-admin').get(f'/reports/scan/{report_id}/preview')
        self.assertEqual((refused.status_code, refused.get_json()['error']), (409, 'not_previewable'))
        self.assertEqual(len(self.audits('scan_report_downloaded')), audited)

    def test_access_to_a_word_file_is_the_access_to_a_pdf(self):
        report_id = self.docx_report(requester='rpt-owner')
        for uid in ALLOWED:
            with self.subTest(user=uid):
                client = self.client_as(uid)
                self.assertEqual(client.get(f'/reports/scan/{report_id}/download').status_code, 200)
                self.assertEqual(client.get(f'/reports/scan/{report_id}/').status_code, 200)
        for uid in DENIED:
            with self.subTest(user=uid):
                client = self.client_as(uid)
                self.assertHidden(client.get(f'/reports/scan/{report_id}/download'))
                self.assertHidden(client.get(f'/reports/scan/{report_id}/preview'))
                self.assertHidden(client.get(f'/reports/scan/{report_id}/'))
        self.assertEqual(self.app.test_client().get(f'/reports/scan/{report_id}/download').status_code, 302)


class WordPagesTestCase(_WordBase):

    def test_the_detail_page_offers_the_word_download_and_the_edited_copy_note(self):
        report_id = self.docx_report()
        client = self.client_as('rpt-admin')
        page = client.get(f'/reports/scan/{report_id}/').get_data(as_text=True)
        self.assertIn('Word (DOCX)', page)
        self.assertIn('Download Word', page)
        self.assertNotIn('/preview', page)
        self.assertIn('data-scan-report-docx-note', page)
        self.assertNotIn('data-scan-report-csv-note', page)
        self.assertIn(hashlib.sha256(WORD).hexdigest(), page)
        self.assertRegex(page, r'name="format" value="docx"')                  # "Generate again" asks for Word again

    def test_the_list_marks_a_word_report(self):
        report_id = self.docx_report()
        page = self.client_as('rpt-admin').get('/reports/scan/').get_data(as_text=True)
        self.assertIn(f'data-scan-report-row="{report_id}"', page)
        self.assertIn('data-scan-report-format="docx"', page)

    def test_the_verify_page_accepts_word_files(self):
        page = self.client_as('rpt-admin').get('/reports/scan/verify').get_data(as_text=True)
        self.assertIn('.docx', page)


class WordVerifyTestCase(_WordBase):

    def verify(self, uid, report_no, payload=None, sha256=None, name='report.docx'):
        data = {'report_no': report_no}
        if payload is not None:
            data['file'] = (io.BytesIO(payload), name)
        if sha256 is not None:
            data['sha256'] = sha256
        response = self.client_as(uid).post('/reports/scan/verify', data=data, content_type='multipart/form-data')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_a_word_file_matches_by_file_and_by_hash_and_an_edited_copy_does_not(self):
        report_id = self.docx_report(requester='rpt-owner')
        number = self.report_no(report_id)
        match = 'data-status-band="scan-report-verify-match"'
        mismatch = 'data-status-band="scan-report-verify-mismatch"'
        self.assertIn(match, self.verify('rpt-owner', number, WORD))
        self.assertIn(match, self.verify('rpt-owner', number, sha256=hashlib.sha256(WORD).hexdigest()))
        # Word saves a changed file: it is no longer the issued one.
        edited = make_docx('RPT-02 test report, edited')
        self.assertIn(mismatch, self.verify('rpt-owner', number, edited))
        self.assertIn(mismatch, self.verify('rpt-owner', self.report_no(self.r3), WORD))
        self.assertNotIn('rpt-project-one', self.verify('rpt-owner2', number, WORD))


class WordEndToEndTestCase(_WordBase):
    """The real services: a Word request goes through the real sweep and comes out `ready` with the file's own hash."""

    def request(self, language='tr', client=None):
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
        owner = client or self.client_as('rpt-owner')
        response = owner.post(self.new_url(), data=self.form(format='docx', language=language))
        self.assertEqual(response.status_code, 303)
        return owner, int(response.headers['Location'].rstrip('/').rsplit('/', 1)[1])

    def sweep(self, sent=None):
        class CapturingMail:
            def send(self, message):
                if sent is not None:
                    sent.append(message)

        with self.app.app_context(), patch('services.email_service.get_mail_client', return_value=CapturingMail()):
            from models import db
            from services import scan_report_jobs
            return scan_report_jobs.run_sweep(db.session)

    def test_a_word_request_is_made_by_the_queue_and_downloads_as_what_it_is(self):
        sent = []
        owner, report_id = self.request('tr')
        stats = self.sweep(sent)
        self.assertEqual((stats['claimed'], stats['ready'], stats['failed']), (1, 1, 0), stats)

        download = owner.get(f'/reports/scan/{report_id}/download')
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.headers['Content-Type'], DOCX_MEDIA)
        self.assertTrue(download.data.startswith(b'PK'))
        with zipfile.ZipFile(io.BytesIO(download.data)) as archive:
            self.assertIsNone(archive.testzip())
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            row = db.session.get(NativeScanReport, report_id)
            self.assertEqual((row.status, row.format), ('ready', 'docx'))
            self.assertEqual(hashlib.sha256(download.data).hexdigest(), row.pdf_sha256)
            self.assertEqual(row.file_sha256, row.pdf_sha256)
            self.assertEqual(len(download.data), row.size_bytes)
            number = row.report_no
        text = body_text(download.data)
        self.assertIn(number, text)
        self.assertIn('Belge kontrolü', text)                       # the report's language, not the page's
        self.assertIn('rpt-project-one', text)
        self.assertNotIn('2021', text)
        # The e-mail is the same link and carries no file, whatever the format.
        self.assertEqual([m.recipients for m in sent], [['rpt-owner@example.com']])
        self.assertEqual(sent[0].attachments, [])
        self.assertIn(f'https://dash.example.com/reports/scan/{report_id}/', sent[0].html)
        self.assertIn('data-status-band="scan-report-verify-match"', owner.post(
            '/reports/scan/verify', data={'report_no': number, 'file': (io.BytesIO(download.data), 'r.docx')},
            content_type='multipart/form-data').get_data(as_text=True))

    def test_a_word_file_over_the_limit_fails_for_good_with_the_file_sentence(self):
        owner, report_id = self.request('en')
        with patch('services.scan_report_jobs.SCAN_REPORT_MAX_FILE_BYTES', 2000):
            stats = self.sweep()
        self.assertEqual((stats['ready'], stats['failed']), (0, 1), stats)
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            row = db.session.get(NativeScanReport, report_id)
            self.assertEqual((row.status, row.pdf_data), ('failed', None))
            self.assertTrue(row.error_i18n['msgid'].startswith('The report file is %(size)s MB'))
        self.assertEqual(owner.get(f'/reports/scan/{report_id}/download').status_code, 409)
        self.assertEqual(self.sweep()['claimed'], 0)                # a refusal is not retried


if __name__ == '__main__':
    unittest.main()
