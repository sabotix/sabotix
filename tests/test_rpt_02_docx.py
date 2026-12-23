"""RPT-02 parts 2 and 2b: the scan report as a Word document (`services/scan_report_docx.py`).

PostgreSQL (`pg_support`), the real collectors and the world of `tests/test_rpt_01_scan_report_service.py`. A DOCX is
drawn from the very view dictionary the PDF is drawn from (`_view`, `_view_delta`, `_view_portfolio`), so the checks
read the file back with python-docx and compare it with that view and with the PDF template: the section titles are the
PDF's `h2` list, in the same order and language; the finding tables hold one row per finding with a repeating header
row; the document control carries the report number, the data snapshot and the verification address; the file is a
valid zip, carries no person and no 2021 OWASP edition; scanner text goes in as text; the logo comes from branding;
and the row limits, the format registry and the dispatch are those of part 1.
"""
import base64
import datetime as dt
import html
import io
import os
import re
import sys
import unittest
import zipfile
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from docx import Document  # noqa: E402
from docx.oxml.ns import qn  # noqa: E402

from tests.test_rpt_01_scan_report_service import _Base, png_bytes  # noqa: E402

DOCX_MEDIA = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'


def load(payload):
    return Document(io.BytesIO(payload))


def body_text(doc):
    """Every paragraph of the body, tables included, in document order, one per line."""
    return '\n'.join(''.join(t.text or '' for t in p.iter(qn('w:t'))) for p in doc.element.body.iter(qn('w:p')))


def section_titles(doc):
    """The titles Word's navigation pane lists, plus the contents page's own title: the PDF's `h2` elements."""
    return [p.text for p in doc.paragraphs if p.style.name in ('Heading 1', 'Contents Title')]


def table_rows(table):
    return [[cell.text for cell in row.cells] for row in table.rows]


def tables_with_header(doc, first, *rest):
    return [t for t in doc.tables if t.rows and [c.text for c in t.rows[0].cells][:1 + len(rest)] == [first, *rest]]


class _DocxBase(_Base):

    def docx_for(self, scope, language='en', *, generated='2026-10-07T14:05:12', fmt='docx'):
        """(data, bytes) of the Word report for a scope, drawn the way the queue draws it."""
        from services import scan_report_service as svc
        report = svc.enqueue(scope, None, self.user, fmt=fmt)
        data = svc.collect_for(svc.scope_for_report(report))
        data['document']['generated_at'] = generated
        return data, svc.render(data, language, 'docx')

    def pdf_titles(self, data, language):
        """The `h2` titles of the PDF template for the same data and language."""
        from flask import render_template
        from flask_babel import force_locale
        from services import scan_report_service as svc
        template, view_name = svc._RENDERERS[data.get('kind') or 'environment']
        with force_locale(language):
            page = render_template(template, **getattr(svc, view_name)(data, language))
        return [html.unescape(re.sub(r'<[^>]+>', '', raw)).strip() for raw in re.findall(r'<h2[^>]*>(.*?)</h2>', page, re.S)]


class EnvironmentDocxTestCase(_DocxBase):

    def env_docx(self, language='en', **opts):
        options = {'prepared_for': 'Ağrı Güvenlik İşleri', 'language': language, **opts}
        return self.docx_for(self.scope(scan_tool=self.fortify, options=options), language)

    def test_the_file_is_a_valid_word_document(self):
        _data, payload = self.env_docx()
        self.assertTrue(payload.startswith(b'PK'))
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            self.assertIsNone(archive.testzip())
            names = archive.namelist()
            self.assertIn('word/document.xml', names)
            self.assertIn('[Content_Types].xml', names)
            self.assertIn('wordprocessingml.document.main+xml', archive.read('[Content_Types].xml').decode())
        document = load(payload)
        self.assertGreater(len(document.paragraphs), 50)
        self.assertGreater(len(document.tables), 10)

    def test_the_sections_are_the_pdfs_in_the_same_order_in_both_languages(self):
        for language in ('en', 'tr'):
            with self.subTest(language=language):
                data, payload = self.env_docx(language)
                self.assertEqual(section_titles(load(payload)), self.pdf_titles(data, language))

    def test_an_english_report_reads_in_english_with_the_key_facts(self):
        data, payload = self.env_docx('en')
        text = body_text(load(payload))
        for fact in ('Document control', 'Executive Summary', 'Oct 7, 2026', 'Confidential', '26.1.0.0059',
                     'Not recorded', 'Approved by Mehmet', 'compile-time constant', 'Scan host',
                     'build-host-7 (Linux)', 'Ağrı Güvenlik İşleri', 'Priority recommendations',
                     'Appendix A — Standards', '— Definitions'):
            self.assertIn(fact, text)
        self.assertIn(data['document']['report_no'], text)
        self.assertNotIn('jenkins', text)                       # K7: the host is printed, the user name never
        self.assertNotIn('rpt-build', text)                     # the command line only in the opt-in appendix

    def test_a_turkish_report_reads_in_turkish_and_keeps_the_letters(self):
        _data, payload = self.env_docx('tr')
        text = body_text(load(payload))
        for word in ('Belge kontrolü', 'Yönetici özeti', 'İçindekiler', 'Genel risk seviyesi', 'Öncelikli öneriler',
                     'Tarama makinesi', 'Onay', 'OWASP Top 10 2025', 'Ek A — Standartlar', 'Önerilen düzeltme',
                     'Gizli', 'Giderildi', '7 Eki 2026', 'Mehmet Öztürk', 'Ağrı Güvenlik İşleri', 'ğüşıöçİ'):
            self.assertIn(word, text)
        self.assertNotIn('Document control', text)
        self.assertNotIn('Executive Summary', text)

    def test_the_document_control_carries_number_snapshot_and_verification_address(self):
        from services import scan_report_service as svc
        data, payload = self.env_docx('en')
        document = load(payload)
        control = next(t for t in document.tables if t.rows[0].cells[0].text == 'Report number'
                       and any(r.cells[0].text == 'Verification address' for r in t.rows))
        facts = {row.cells[0].text: row.cells[1].text for row in control.rows}
        snapshot = svc.snapshot_hash(data)
        self.assertEqual(facts['Report number'], data['document']['report_no'])
        self.assertEqual(facts['Data snapshot (SHA-256)'].replace('\n', ''), snapshot)
        self.assertTrue(facts['Verification address'].endswith('/reports/scan/verify'))
        self.assertEqual(facts['Language'], 'English')
        self.assertIn('Zeynep Kaya (', facts['Generated by'])        # the requester is named in the document ...
        self.assertIn('UTC', facts['Generated at'])
        self.assertIn('Tag Release', facts['Scope'])

    def test_an_editable_copy_says_so_and_names_the_word_file(self):
        text = body_text(load(self.env_docx('en')[1]))
        self.assertIn('This document is an editable copy', text)
        self.assertIn('the SHA-256 of this Word file is stored', text)
        self.assertNotIn('SHA-256 of this PDF file', text)
        tr = body_text(load(self.env_docx('tr')[1]))
        self.assertIn('düzenlenebilir', tr)

    def test_the_finding_table_has_one_row_per_finding_and_a_repeating_header(self):
        data, payload = self.env_docx('en')
        document = load(payload)
        tables = [t for t in tables_with_header(document, 'No.', 'Severity', 'Title', 'OWASP', 'Location', 'Status')]
        self.assertTrue(tables)
        rows = sum(len(t.rows) - 1 for t in tables)
        self.assertEqual(rows, len(data['findings']))
        for table in tables:
            header = table.rows[0]._tr.trPr
            self.assertIsNotNone(header.find(qn('w:tblHeader')))
            for row in table.rows:
                self.assertIsNotNone(row._tr.trPr.find(qn('w:cantSplit')))
        numbers = [row[0] for t in tables for row in table_rows(t)[1:]]
        self.assertEqual(numbers, [str(n) for n in range(1, len(data['findings']) + 1)])
        # Fortify scans carry the folder column.
        self.assertEqual(table_rows(tables[0])[0][-1], 'Fortify folder')

    def test_grouping_by_owasp_category_keeps_one_row_per_finding(self):
        data, payload = self.env_docx('en', group_by='owasp2025')
        document = load(payload)
        tables = tables_with_header(document, 'No.', 'Severity', 'Title', 'OWASP', 'Location', 'Status')
        rows = [r for t in tables for r in table_rows(t)[1:]]
        group_rows = [r for r in rows if r[0].startswith(('A', 'Not mapped'))]
        self.assertEqual(len(rows) - len(group_rows), len(data['findings']))
        self.assertTrue(group_rows)

    def test_a_code_block_is_a_shaded_single_spaced_monospaced_paragraph(self):
        from services import scan_report_service as svc
        data, _payload = self.env_docx('en')
        target = next(f for f in data['findings'] if 'text' in f)
        target['text']['description'] = [
            {'kind': 'text', 'text': 'Tainted input reaches a query.'},
            {'kind': 'code', 'caption': 'Vulnerable Code (a.py)', 'lines': ['q = "SELECT " + name', 'run(q)']}]
        document = load(svc.render(data, 'en', 'docx'))
        block = next(p for p in document.paragraphs if 'run(q)' in p.text)
        self.assertEqual(block.text, 'q = "SELECT " + name\nrun(q)')
        self.assertEqual(block.paragraph_format.line_spacing, 1.0)
        self.assertEqual(block.runs[0].font.name, 'Consolas')
        self.assertEqual(block._p.pPr.find(qn('w:shd')).get(qn('w:fill')), 'F1F5F9')
        caption = next(p for p in document.paragraphs if p.text == 'Vulnerable Code (a.py)')
        self.assertTrue(caption.paragraph_format.keep_with_next)

    def test_scanner_text_goes_in_as_text_never_as_markup_or_a_field(self):
        from services import scan_report_service as svc
        data, _payload = self.env_docx('en')
        data['findings'][0]['title'] = '<img src=x onerror=alert(1)> Title {{7*7}} =HYPERLINK("http://evil.example")'
        data['findings'][0]['category'] = None
        payload = svc.render(data, 'en', 'docx')
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            xml = archive.read('word/document.xml').decode('utf-8')
        self.assertIn('&lt;img src=x onerror=alert(1)&gt; Title {{7*7}}', xml)
        self.assertNotIn('<img', xml)
        self.assertNotIn('w:hyperlink', xml)
        self.assertNotIn('w:instrText', xml)
        self.assertIn('=HYPERLINK(', body_text(load(payload)))                # a Word cell is not a spreadsheet cell

    def test_the_file_carries_no_person_and_no_2021_edition(self):
        data, payload = self.env_docx('en')
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            core = archive.read('docProps/core.xml').decode('utf-8')
            parts = '\n'.join(archive.read(name).decode('utf-8', 'ignore') for name in archive.namelist()
                              if name.endswith('.xml'))
        for name in ('Zeynep', 'Kaya', 'Mehmet', 'jenkins', 'Ayşe'):
            self.assertNotIn(name, core)
        document = load(payload)
        properties = document.core_properties
        self.assertEqual(properties.last_modified_by, '')
        self.assertNotIn('2021', parts)
        for language in ('en', 'tr'):
            self.assertNotIn('2021', body_text(load(self.env_docx(language)[1])))

    def test_core_properties_are_the_generation_time_and_the_site_name(self):
        from services import scan_report_service as svc
        data, _payload = self.env_docx('en')
        view = svc._view(data, 'en')
        document = load(svc.render(data, 'en', 'docx'))
        moment = dt.datetime(2026, 10, 7, 14, 5, 12)
        self.assertEqual(document.core_properties.created.replace(tzinfo=None), moment)
        self.assertEqual(document.core_properties.modified.replace(tzinfo=None), moment)
        self.assertEqual(document.core_properties.author, view['site_name'])
        self.assertIn(data['document']['report_no'], document.core_properties.title)

    def test_page_numbers_are_fields_and_the_cover_has_no_header(self):
        data, payload = self.env_docx('en')
        document = load(payload)
        section = document.sections[0]
        self.assertTrue(section.different_first_page_header_footer)
        footer = section.footer._element.xml
        self.assertIn(' PAGE ', footer)
        self.assertIn(' NUMPAGES ', footer)
        self.assertEqual(section.first_page_header.paragraphs[0].text, '')
        header = ''.join(p.text for p in section.header.paragraphs)
        self.assertIn(data['document']['report_no'], header)
        self.assertEqual((round(section.page_width.cm, 1), round(section.page_height.cm, 1)), (21.0, 29.7))

    def test_a_turkish_footer_keeps_the_page_fields(self):
        footer = load(self.env_docx('tr')[1]).sections[0].footer._element.xml
        self.assertIn('Sayfa', footer)
        self.assertIn(' PAGE ', footer)
        self.assertIn(' NUMPAGES ', footer)

    def test_the_logo_comes_from_branding_and_the_site_name_stands_in_without_one(self):
        from services.branding_service import BrandingService
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('SITE_NAME', 'Acme <Security>')
        settings.set('SITE_LOGO_BASE64', base64.b64encode(png_bytes()).decode())
        settings.set('SITE_LOGO_MIME', 'image/png')
        BrandingService.invalidate_cache()
        with_logo = self.env_docx('en')[1]
        with zipfile.ZipFile(io.BytesIO(with_logo)) as archive:
            media = [n for n in archive.namelist() if n.startswith('word/media/')]
        self.assertTrue(media)
        document = load(with_logo)
        self.assertIn('w:drawing', document.sections[0].header._element.xml)           # the page header's small logo
        self.assertEqual(len(document.inline_shapes), 1)                                # and the cover's
        self.assertIn('Acme <Security>', body_text(document))
        settings.set('SITE_LOGO_BASE64', '')
        settings.set('SITE_LOGO_MIME', '')
        BrandingService.invalidate_cache()
        without = self.env_docx('en')[1]
        with zipfile.ZipFile(io.BytesIO(without)) as archive:
            self.assertFalse([n for n in archive.namelist() if n.startswith('word/media/')])
        document = load(without)
        self.assertEqual(len(document.inline_shapes), 0)
        self.assertIn('Acme <Security>', ''.join(p.text for p in document.sections[0].header.paragraphs))

    def test_the_command_line_appendix_is_opt_in(self):
        plain = body_text(load(self.env_docx('en')[1]))
        self.assertNotIn('Command Line and Warnings', plain)
        full = body_text(load(self.env_docx('en', appendix_b=True)[1]))
        self.assertIn('Command Line and Warnings', full)
        self.assertIn('-scan -b rpt-build', full)
        self.assertIn('Could not resolve a reference', full)
        self.assertNotIn('jenkins', full)

    def test_a_stored_command_line_with_credentials_prints_masked_in_word_and_pdf(self):
        # Review 086 O1: an import stored before the masking rule was widened; the stored value and the snapshot
        # hash stay as they are, the paper says ***.
        from services import scan_report_service as svc
        meta = dict(self.new_import.scan_metadata or {})
        meta['command_line'] = ['-scan', '-Dsonar.login=sqp_secret', '-p', 'hunter2',
                                'https://admin:pw-secret@sonar.example/x']
        self.new_import.scan_metadata = meta
        self.db.session.commit()
        data, payload = self.env_docx('en', appendix_b=True)
        text = body_text(load(payload))
        for secret in ('sqp_secret', 'hunter2', 'pw-secret'):
            self.assertNotIn(secret, text)
        self.assertIn('-scan -Dsonar.login=*** -p *** https://***@sonar.example/x', text)
        stream = data['streams'][0]
        self.assertIn('-Dsonar.login=sqp_secret', stream['scan_metadata']['command_line'])    # data untouched
        view = svc._view(data, 'en')
        self.assertEqual(view['streams'][0]['meta']['command_line'],                             # what the PDF prints
                         ['-scan', '-Dsonar.login=***', '-p', '***', 'https://***@sonar.example/x'])

    def test_the_compliance_appendix_is_opt_in_and_names_the_requirements(self):
        plain = body_text(load(self.env_docx('en')[1]))
        self.assertNotIn('Compliance Mapping', plain)
        data, payload = self.env_docx('en', compliance=True, regulatory_context=True)
        text = body_text(load(payload))
        self.assertIn('Compliance Mapping', text)
        self.assertIn('PCI DSS v4.0.1', text)
        self.assertIn('Regulatory context', text)
        self.assertEqual(section_titles(load(payload)), self.pdf_titles(data, 'en'))

    def test_a_report_with_no_findings_is_still_a_document(self):
        data, payload = self.env_docx('en', states=['out_of_scope'])
        self.assertEqual(data['counts']['total'], 0)
        text = body_text(load(payload))
        self.assertIn('No findings match', text)
        self.assertIn('There are no open findings', text)

    def test_the_detail_cap_is_said_in_the_document(self):
        from services import scan_report_service as svc
        with patch.object(svc, 'SCAN_REPORT_MAX_DETAILED', 2):
            data, payload = self.env_docx('en')
        self.assertIn('Details are given for the 2 most severe of 5 findings', body_text(load(payload)))

    def test_the_severity_bar_is_shaded_cells_in_the_severity_colours(self):
        data, payload = self.env_docx('en')
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            xml = archive.read('word/document.xml').decode('utf-8')
        for colour in ('A51C2C', 'C85F10'):                     # Critical and High
            self.assertIn(f'w:fill="{colour}"', xml)


class FormatRegistryTestCase(_DocxBase):

    def test_docx_is_an_available_format_after_the_pdf(self):
        from services import scan_report_service as svc
        self.assertEqual(svc.AVAILABLE_FORMATS, ('pdf', 'docx', 'csv'))
        self.assertEqual(svc.normalize_format('DOCX'), 'docx')

    def test_render_dispatches_to_the_word_writer(self):
        from services import scan_report_service as svc
        data, payload = self.docx_for(self.scope(scan_tool=self.fortify))
        self.assertTrue(payload.startswith(b'PK'))
        self.assertTrue(svc.render(data, 'en', 'pdf').startswith(b'%PDF'))
        self.assertTrue(svc.render(data, 'en', 'csv').startswith(b'\xef\xbb\xbf'))

    def test_a_request_for_a_word_file_is_queued_in_that_format_and_a_schedule_stays_a_pdf(self):
        from models.native import NativeScanReportSchedule
        from services import scan_report_service as svc
        row = svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user, fmt='docx')
        self.assertEqual(row.format, 'docx')
        self.assertNotIn('format', row.options)
        schedule = NativeScanReportSchedule(environment_id=self.env.id, project_id=self.project.id,
                                            cadence='weekly', weekday=0, options=svc.normalize_options({}))
        self.db.session.add(schedule)
        self.db.session.flush()
        scheduled = svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user, schedule=schedule, fmt='docx')
        self.assertEqual(scheduled.format, 'pdf')

    def test_the_snapshot_hash_does_not_depend_on_pdf_or_word(self):
        from services import scan_report_service as svc
        pdf = svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user, fmt='pdf')
        word = svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user, fmt='docx')
        self.assertEqual(svc.snapshot_hash(svc.collect_for(svc.scope_for_report(pdf))),
                         svc.snapshot_hash(svc.collect_for(svc.scope_for_report(word))))

    def test_a_word_file_keeps_the_2500_row_limit_and_its_refusal_names_the_csv_file(self):
        # RPT-02-F2: an environment PDF lists up to 20,000 rows (Appendix D above 2,500); Word stays at 2,500.
        from models.native import NativeScanReport
        from services import scan_report_service as svc
        self.assertEqual((svc.row_limit('pdf'), svc.row_limit('docx'), svc.row_limit('csv')), (20000, 2500, 20000))
        with patch.object(svc, 'SCAN_REPORT_TABLE_PDF_FROM_ROWS', 2):
            with self.assertRaises(svc.ScopeTooLarge) as caught:
                svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user, fmt='docx')
            message = caught.exception.user_message()
            self.assertIn('Word limit is 2', message)
            self.assertIn('CSV', message)
            self.assertEqual(NativeScanReport.query.count(), 0)

    def test_the_word_file_is_hashed_as_the_file_it_is(self):
        import hashlib
        from services import scan_report_service as svc
        _data, payload = self.docx_for(self.scope(scan_tool=self.fortify))
        self.assertEqual(svc.sha256_hex(payload), hashlib.sha256(payload).hexdigest())

    def test_an_unknown_kind_is_an_error_not_an_empty_file(self):
        from services import scan_report_docx, scan_report_service as svc
        data, _payload = self.docx_for(self.scope(scan_tool=self.fortify))
        data['kind'] = 'unknown'
        with self.assertRaises(scan_report_docx.DocxRenderError):
            svc.render(data, 'en', 'docx')

    def test_python_docx_is_a_direct_dependency(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, 'pyproject.toml'), encoding='utf-8') as handle:
            text = handle.read()
        self.assertRegex(text, r'"python-docx \(>=1\.2\.0,<2\.0\.0\)"')


class ComparisonDocxTestCase(_DocxBase):

    def delta(self, language='en'):
        from services import scan_report_delta as delta
        scope = delta.resolve_delta_scope(self.env, f'import:{self.old_import.id}', 'latest',
                                          {'min_severity': 'Info', 'detail': True, 'language': language})
        return self.docx_for(scope, language)

    def test_the_sections_are_the_pdfs_in_both_languages(self):
        for language in ('en', 'tr'):
            with self.subTest(language=language):
                data, payload = self.delta(language)
                self.assertEqual(data['kind'], 'delta')
                titles = section_titles(load(payload))
                self.assertEqual(titles, self.pdf_titles(data, language))
                self.assertEqual(len(titles), 13)           # contents, 10 numbered sections, two appendices

    def test_the_buckets_have_their_headings_counts_and_rows(self):
        data, payload = self.delta('en')
        document = load(payload)
        text = body_text(document)
        for heading in ('New Findings', 'Fixed Findings', 'Findings with a Changed Status', 'Ongoing Findings',
                        'Not Seen, Not Closed', 'Comparison Report'):
            self.assertIn(heading, text)
        lines = [p.text for p in document.paragraphs if p.text.startswith('Findings: ')]
        keys = ('new', 'fixed', 'changed', 'ongoing', 'unseen_open')
        self.assertEqual(len(lines), 5)
        for line, key in zip(lines, keys):
            self.assertTrue(line.startswith(f"Findings: {data['counts'][key]['total']}"), (line, key))
        tables = [t for t in document.tables if [c.text for c in t.rows[0].cells][:4] == ['No.', 'Severity', 'Title', 'OWASP']
                  and len(t.rows[0].cells) == 6]
        self.assertEqual(sum(len(t.rows) - 1 for t in tables), len(data['findings']))
        self.assertTrue(data['findings'])
        summary = data['counts']
        self.assertIn(f"Open findings: {summary['open_b0']} at the baseline, {summary['open_b1']} at the target.", text)
        self.assertIn('Baseline data snapshot (SHA-256)' if data['scope']['baseline'].get('snapshot_sha256')
                      else 'Baseline states', text)

    def test_the_new_group_names_the_new_finding_and_the_ongoing_one_the_old(self):
        data, payload = self.delta('en')
        by_bucket = {}
        for f in data['findings']:
            by_bucket.setdefault(f['bucket'], []).append(f['title'])
        text = body_text(load(payload))
        self.assertIn('Cross-Site Scripting', ' '.join(by_bucket['new']))
        self.assertIn('Cross-Site Scripting', text)
        self.assertNotIn('2021', text)

    def test_a_turkish_comparison_reads_in_turkish(self):
        _data, payload = self.delta('tr')
        text = body_text(load(payload))
        for word in ('Karşılaştırma Raporu', 'Yeni bulgular', 'Giderilen bulgular', 'Temel', 'Hedef', 'Belge kontrolü'):
            self.assertIn(word, text)
        self.assertNotIn('New Findings', text)

    def test_the_details_carry_the_since_the_baseline_row(self):
        _data, payload = self.delta('en')
        document = load(payload)
        rows = [r for t in document.tables for r in table_rows(t) if r[0] == 'Since the baseline']
        self.assertTrue(rows)
        self.assertTrue(all(r[1] for r in rows))


class ProjectDocxTestCase(_DocxBase):

    def report(self, language='en', kind='project'):
        from models.native import NativeProduct
        from services import scan_report_portfolio as srp
        root = self.project if kind == 'project' else NativeProduct.query.filter_by(name='rpt-portfolio').one()
        scope = srp.resolve_portfolio_scope(root, kind, {'min_severity': 'Info', 'language': language})
        return self.docx_for(scope, language)

    def test_the_sections_are_the_pdfs_in_both_languages_for_both_kinds(self):
        for kind in ('project', 'portfolio'):
            for language in ('en', 'tr'):
                with self.subTest(kind=kind, language=language):
                    data, payload = self.report(language, kind)
                    self.assertEqual(data['kind'], kind)
                    self.assertEqual(section_titles(load(payload)), self.pdf_titles(data, language))

    def test_the_environment_table_has_every_environment_and_says_when_one_was_never_scanned(self):
        data, payload = self.report('en')
        document = load(payload)
        (table,) = tables_with_header(document, 'Project › Environment', 'Scanner and last scan', 'Risk')
        rows = table_rows(table)
        labels = [r[0] for r in rows[1:]]
        self.assertTrue(any(label.startswith('rpt-project › Tag Release') for label in labels), labels)
        self.assertTrue(any(label.startswith('rpt-project › Other') for label in labels), labels)
        other = next(r for r in rows if r[0].startswith('rpt-project › Other'))
        self.assertIn('No scan run', ' '.join(other))
        tag = next(r for r in rows if r[0].startswith('rpt-project › Tag Release'))
        self.assertIn('Fortify Scan', tag[1])
        self.assertEqual(rows[-1][0], 'Total')
        self.assertEqual(rows[-1][3], str(data['summary']['open_critical']))

    def test_the_cover_and_summary_say_what_the_pdf_says(self):
        _data, payload = self.report('en')
        text = body_text(load(payload))
        for fact in ('Project Security Status Report', 'Project report', 'Riskiest environments',
                     'Highlighted Findings', 'Most affected environments by category',
                     'This document summarises the security findings of the named project.',
                     '2 environments', 'The overall risk level is that of the worst environment.'):
            self.assertIn(fact, text)
        self.assertNotIn('2021', text)

    def test_a_product_report_names_its_projects(self):
        _data, payload = self.report('en', 'portfolio')
        text = body_text(load(payload))
        self.assertIn('Product Security Status Report', text)
        self.assertIn('Product report', text)
        self.assertIn('rpt-project', text)

    def test_a_turkish_project_report(self):
        _data, payload = self.report('tr')
        text = body_text(load(payload))
        for word in ('Proje güvenlik durum raporu', 'Belge kontrolü', 'Ortamlar', 'En riskli ortamlar'):
            self.assertIn(word, text)
        self.assertNotIn('Document control', text)

    def test_the_cover_counts_projects_and_environments_with_plural_forms(self):
        _data, payload = self.report('en')
        text = body_text(load(payload))
        self.assertIn('1 project · 2 environments', text)


if __name__ == '__main__':
    unittest.main()
