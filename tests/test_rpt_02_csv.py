"""RPT-02 part 1: the scan report as a CSV file (`services/scan_report_csv.py`) and the format of a request.

PostgreSQL (`pg_support`), the real collectors and the world of `tests/test_rpt_01_scan_report_service.py`. What is
checked: the dialect (UTF-8 with a byte-order mark, CRLF, comma, RFC 4180 quoting), one line per finding for an
environment report and per environment for a project report, the comparison's group and baseline state columns, the
report number on every line, ISO dates, English and Turkish headers and values, formula cells neutralised, the
compliance and detail columns only when asked for, the text of every row (K3 a) against the PDF's first 300, the
snapshot hash not depending on the format, the row limits and the CSV hint in the PDF refusal, and `csv_safe`.
"""
import csv
import io
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_rpt_01_scan_report_service import _Base  # noqa: E402


def parse(payload):
    """(header, [dict per row]) of a CSV file as bytes, read the way a spreadsheet would: BOM stripped, CRLF."""
    text = payload.decode('utf-8-sig')
    rows = list(csv.reader(io.StringIO(text, newline='')))
    header = rows[0]
    return header, [dict(zip(header, row)) for row in rows[1:]]


class CsvSafeTestCase(unittest.TestCase):

    def test_a_formula_start_is_quoted_and_numbers_are_left_alone(self):
        from utils.csv_safe import safe_cell
        for text in ('=1+1', '+1', '-1', '@SUM(A1)', '\tx', '\rx'):
            self.assertEqual(safe_cell(text), "'" + text)
        for text in ('plain', 'a=b', '', ' =x'):
            self.assertEqual(safe_cell(text), text)
        self.assertEqual(safe_cell(None), '')
        self.assertEqual(safe_cell(-5), -5)
        self.assertEqual(safe_cell(0.25), 0.25)
        self.assertIs(safe_cell(True), True)

    def test_the_audit_export_uses_the_same_function(self):
        import routes.config
        import inspect
        source = inspect.getsource(routes.config.export_audit_log)
        self.assertIn('utils.csv_safe import safe_cell', source)
        self.assertNotIn("('=', '+', '-', '@'", source)


class EnvironmentCsvTestCase(_Base):

    def report(self, fmt='csv', **opts):
        """A queued report row in `fmt` and its scope (the stored row gives the scope back), as the queue sees them."""
        from services import scan_report_service as svc
        options = {'min_severity': 'Info', **opts}
        row = svc.enqueue(self.scope(scan_tool=self.fortify, options=options), None, self.user, fmt=fmt)
        return row, svc.scope_for_report(row)

    def csv(self, language='en', **opts):
        from services import scan_report_service as svc
        row, scope = self.report('csv', language=language, **opts)
        data = svc.collect_for(scope)
        return row, data, svc.render(data, language, 'csv')

    def test_the_dialect_is_utf8_with_bom_crlf_comma_and_quoting(self):
        _row, data, payload = self.csv()
        self.assertTrue(payload.startswith(b'\xef\xbb\xbf'))
        text = payload.decode('utf-8')
        lines = text.split('\r\n')
        self.assertEqual(lines[-1], '')                          # ends with a line end
        self.assertNotIn('\r\n\r\n', text)
        header, rows = parse(payload)
        self.assertEqual(header[0], 'Report no')
        self.assertEqual(len(rows), len(data['findings']))
        # The multi-line description of a finding stays in one quoted cell.
        self.assertEqual(sum(1 for _ in csv.reader(io.StringIO(text.lstrip('﻿'), newline=''))), len(rows) + 1)

    def test_one_line_per_finding_with_the_report_number_and_iso_dates(self):
        row, data, payload = self.csv()
        _header, rows = parse(payload)
        self.assertEqual({r['Report no'] for r in rows}, {row.report_no})
        by_id = {int(r['Finding ID']): r for r in rows}
        self.assertEqual(set(by_id), {self.f_open.id, self.f_stale_kev.id, self.f_fixed.id, self.f_ra.id, self.f_fp.id})
        opened = by_id[self.f_open.id]
        self.assertEqual((opened['Product'], opened['Project'], opened['Environment']),
                         ('rpt-portfolio', 'rpt-project', 'Tag Release'))
        self.assertEqual((opened['Severity'], opened['State'], opened['Fortify priority']), ('Critical', 'Open', 'Critical'))
        self.assertEqual((opened['First seen'], opened['Line'], opened['CWE']), ('2026-08-11', '1', 'CWE-89'))
        self.assertEqual((opened['Known exploited (KEV)'], opened['EPSS']), ('Yes', '0.5'))
        self.assertEqual(opened['OWASP Top 10 2025'], 'A05')
        self.assertEqual(opened['Scanner finding ID'], 'C' * 32)
        self.assertEqual(by_id[self.f_fixed.id]['Closed on'], '2026-08-11')
        ra = by_id[self.f_ra.id]
        self.assertEqual((ra['Risk accepted until'], ra['Risk accepted by']), ('2027-03-01', 'Mehmet Öztürk'))
        self.assertIn('compile-time constant', by_id[self.f_fp.id]['False positive justification'])
        self.assertEqual(by_id[self.f_open.id]['False positive justification'], '')        # empty, never "N/A"

    def test_headers_and_words_follow_the_report_language(self):
        _row, _data, payload = self.csv('tr')
        header, rows = parse(payload)
        self.assertEqual(header[0], 'Rapor no')
        self.assertIn('Önem derecesi', header)
        by_id = {int(r['Bulgu kimliği']): r for r in rows}
        self.assertEqual(by_id[self.f_open.id]['Önem derecesi'], 'Kritik')
        self.assertEqual(by_id[self.f_open.id]['Durum'], 'Açık')
        self.assertIn('ğüşıöçİ', by_id[self.f_fp.id]['Yanlış pozitif gerekçesi'])
        self.assertEqual(by_id[self.f_open.id]['İlk görülme'], '2026-08-11')       # dates are ISO in every language

    def test_a_cell_that_starts_like_a_formula_is_stored_as_text(self):
        self.f_open.title = '=HYPERLINK("http://evil.example","x")'
        self.f_open.file_path = '@SUM(A1)'
        self.f_stale_kev.title = '-2+3'
        self.db.session.commit()
        _row, _data, payload = self.csv()
        _header, rows = parse(payload)
        by_id = {int(r['Finding ID']): r for r in rows}
        self.assertEqual(by_id[self.f_open.id]['Title'], '\'=HYPERLINK("http://evil.example","x")')
        self.assertEqual(by_id[self.f_open.id]['Location'], "'@SUM(A1)")
        self.assertEqual(by_id[self.f_stale_kev.id]['Title'], "'-2+3")
        for r in rows:
            for value in r.values():
                self.assertFalse(value[:1] in ('=', '@', '\t', '\r'), value)

    def test_compliance_and_detail_columns_only_when_asked_for(self):
        _row, _data, plain = self.csv(detail=False)
        header, _rows = parse(plain)
        for name in ('PCI DSS', 'ISO 27001', 'Description', 'Recommendation', 'References'):
            self.assertNotIn(name, header)
        _row, _data, full = self.csv(detail=True, compliance=True)
        header, rows = parse(full)
        for name in ('PCI DSS', 'ISO 27001', 'Description', 'Recommendation', 'References'):
            self.assertIn(name, header)
        opened = {int(r['Finding ID']): r for r in rows}[self.f_open.id]
        self.assertIn('Tainted input reaches a query.', opened['Description'])
        self.assertEqual(opened['Recommendation'], 'Use parameters.')
        self.assertEqual(opened['References'], 'https://cwe.mitre.org/data/definitions/89.html')
        self.assertTrue(opened['PCI DSS'])

    def test_a_csv_carries_the_text_of_every_row_and_a_pdf_only_the_first_ones(self):
        from services import scan_report_service as svc
        with patch.object(svc, 'SCAN_REPORT_MAX_DETAILED', 2):
            _row, pdf_scope = self.report('pdf', detail=True)
            _row, csv_scope = self.report('csv', detail=True)
            pdf_data = svc.collect_for(pdf_scope)
            csv_data = svc.collect_for(csv_scope)
        self.assertEqual(sum(1 for f in pdf_data['findings'] if 'text' in f), 2)
        self.assertEqual(pdf_data['detailed'], {'shown': 2, 'total': 5})
        self.assertEqual(sum(1 for f in csv_data['findings'] if 'text' in f), 5)
        self.assertEqual(csv_data['detailed'], {'shown': 5, 'total': 5})
        # The data differs, so the snapshot hash does too; without the text the format changes nothing.
        self.assertNotEqual(svc.snapshot_hash(pdf_data), svc.snapshot_hash(csv_data))

    def test_the_snapshot_hash_does_not_depend_on_the_format_without_the_detail_section(self):
        from services import scan_report_service as svc
        _row, pdf_scope = self.report('pdf', detail=False)
        _row, csv_scope = self.report('csv', detail=False)
        self.assertEqual(svc.snapshot_hash(svc.collect_for(pdf_scope)), svc.snapshot_hash(svc.collect_for(csv_scope)))

    def test_render_dispatches_by_format(self):
        from services import scan_report_service as svc
        _row, scope = self.report('csv', detail=False)
        data = svc.collect_for(scope)
        self.assertTrue(svc.render(data, 'en', 'csv').startswith(b'\xef\xbb\xbf'))
        self.assertTrue(svc.render(data, 'en', 'pdf').startswith(b'%PDF'))
        self.assertTrue(svc.render(data, 'en').startswith(b'%PDF'))             # the default is the PDF
        self.assertTrue(svc.render(data, 'en', 'docx').startswith(b'PK'))       # RPT-02 part 2: a zip, the Word file
        with self.assertRaises(svc.ScanReportError):
            svc.render(data, 'en', 'xlsx')

    def test_the_hash_stored_is_the_hash_of_the_file_bytes(self):
        import hashlib
        _row, _data, payload = self.csv()
        from services import scan_report_service as svc
        self.assertEqual(svc.sha256_hex(payload), hashlib.sha256(payload).hexdigest())


class FormatRequestTestCase(_Base):

    def test_the_format_is_the_rows_not_an_option(self):
        from models.native import NativeScanReport
        from services import scan_report_service as svc
        pdf = svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user)
        csv_row = svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user, fmt='CSV')
        self.assertEqual((pdf.format, csv_row.format), ('pdf', 'csv'))
        self.assertNotIn('format', csv_row.options)
        self.assertEqual(NativeScanReport.query.filter_by(format='csv').count(), 1)
        self.assertIn('csv', self.audit_detail(csv_row))
        self.assertNotIn('csv', self.audit_detail(pdf))

    def audit_detail(self, report):
        from models.dashboard import AuditLog
        return AuditLog.query.filter(AuditLog.action == 'scan_report_requested',
                                     AuditLog.detail.like(f'{report.report_no}%')).one().detail

    def test_an_unknown_or_unavailable_format_is_refused(self):
        from models.native import NativeScanReport
        from services import scan_report_service as svc
        for fmt in ('xlsx', 'odt', 'html', '../x'):
            with self.assertRaises(svc.ScanReportError):
                svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user, fmt=fmt)
        self.assertEqual(NativeScanReport.query.count(), 0)
        self.assertEqual(svc.normalize_format(None), 'pdf')
        self.assertEqual(svc.normalize_format(''), 'pdf')

    def test_a_scheduled_report_is_always_a_pdf(self):
        from models.native import NativeScanReportSchedule
        from services import scan_report_service as svc
        schedule = NativeScanReportSchedule(environment_id=self.env.id, project_id=self.project.id,
                                            cadence='weekly', weekday=0, options=svc.normalize_options({}))
        self.db.session.add(schedule)
        self.db.session.flush()
        row = svc.enqueue(self.scope(scan_tool=self.fortify), None, None, schedule=schedule, fmt='csv')
        self.assertEqual(row.format, 'pdf')

    def test_a_csv_has_a_larger_row_limit_and_a_pdf_refusal_names_it(self):
        from models.native import NativeScanReport
        from services import scan_report_service as svc
        self.assertEqual(svc.SCAN_REPORT_MAX_ROWS_CSV, 20000)
        self.assertEqual((svc.row_limit('pdf'), svc.row_limit('csv')), (svc.SCAN_REPORT_MAX_ROWS, 20000))
        with patch.object(svc, 'SCAN_REPORT_MAX_ROWS', 2):
            with self.assertRaises(svc.ScopeTooLarge) as caught:
                svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user)
            self.assertIn('CSV', caught.exception.user_message())
            self.assertEqual(caught.exception.params['csv_limit'], 20000)
            self.assertEqual(NativeScanReport.query.count(), 0)
            row = svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user, fmt='csv')   # 5 rows > 2: fine as CSV
            self.assertEqual(row.format, 'csv')
            data = svc.collect_for(svc.scope_for_report(row))
            self.assertEqual(data['counts']['total'], 5)
        with patch.object(svc, 'SCAN_REPORT_MAX_ROWS_CSV', 3):
            with self.assertRaises(svc.ScopeTooLarge) as caught:
                svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user, fmt='csv')
            self.assertNotIn('CSV', caught.exception.user_message())
            self.assertIn('limit is 3', str(caught.exception))

    def test_a_refusal_is_logged_once(self):
        from services import scan_report_service as svc
        with patch.object(svc, 'SCAN_REPORT_MAX_ROWS', 2), self.assertLogs(svc.logger, 'INFO') as logs:
            with self.assertRaises(svc.ScopeTooLarge):
                svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user)
        self.assertEqual(len([m for m in logs.output if 'was refused' in m]), 1)


class ComparisonAndProjectCsvTestCase(_Base):

    def delta_csv(self, language='en'):
        from services import scan_report_delta as delta
        from services import scan_report_service as svc
        scope = delta.resolve_delta_scope(self.env, f'import:{self.old_import.id}', 'latest',
                                          {'min_severity': 'Info', 'detail': True, 'language': language})
        row = svc.enqueue(scope, user=self.user, fmt='csv')
        data = svc.collect_for(svc.scope_for_report(row))
        return row, data, svc.render(data, language, 'csv')

    def test_a_comparison_has_one_line_per_finding_with_its_group_and_baseline_state(self):
        row, data, payload = self.delta_csv()
        header, rows = parse(payload)
        self.assertEqual(row.kind, 'delta')
        self.assertIn('Comparison', header)
        self.assertIn('State at baseline', header)
        self.assertEqual({r['Report no'] for r in rows}, {row.report_no})
        by_id = {int(r['Finding ID']): r for r in rows}
        for finding in data['findings']:
            line = by_id[finding['id']]
            self.assertTrue(line['Comparison'])
            self.assertEqual(line['State'], {'open': 'Open', 'fixed': 'Fixed', 'risk_accepted': 'Risk accepted',
                                             'false_positive': 'False positive', 'out_of_scope': 'Out of scope'}[finding['state']])
        # The old run saw f_open (open) and f_only_old, f_fixed; the latest run saw f_open, f_stale_kev, f_ra, f_fp.
        self.assertEqual(by_id[self.f_stale_kev.id]['Comparison'], 'New')
        self.assertEqual(by_id[self.f_open.id]['Comparison'], 'Ongoing')

    def test_a_comparison_in_turkish_has_turkish_headers_and_groups(self):
        _row, _data, payload = self.delta_csv('tr')
        header, rows = parse(payload)
        self.assertIn('Karşılaştırma', header)
        self.assertIn('Temeldeki durum', header)
        self.assertIn('Yeni', {r['Karşılaştırma'] for r in rows})

    def project_csv(self, language='en'):
        from services import scan_report_portfolio as srp
        from services import scan_report_service as svc
        scope = srp.resolve_portfolio_scope(self.project, 'project', {'min_severity': 'Info', 'language': language})
        row = svc.enqueue(scope, user=self.user, fmt='csv')
        data = svc.collect_for(svc.scope_for_report(row))
        return row, data, svc.render(data, language, 'csv')

    def test_a_project_report_has_one_line_per_environment(self):
        row, data, payload = self.project_csv()
        header, rows = parse(payload)
        self.assertEqual(row.kind, 'project')
        self.assertEqual(len(rows), len(data['environments']))
        self.assertEqual({r['Environment'] for r in rows}, {'Tag Release', 'Other'})
        self.assertEqual({r['Report no'] for r in rows}, {row.report_no})
        for name in ('Critical (open)', 'Critical (total)', 'Info (open)', 'Info (total)', 'Risk level',
                     'Categories with most open findings (OWASP Top 10 2025)', 'Scanners', 'Last scan'):
            self.assertIn(name, header)
        tag = next(r for r in rows if r['Environment'] == 'Tag Release')
        self.assertEqual(tag['Critical (open)'], '1')
        self.assertEqual(tag['Project'], 'rpt-project')
        self.assertIn('Fortify Scan', tag['Scanners'])
        other = next(r for r in rows if r['Environment'] == 'Other')
        self.assertEqual(other['Risk level'], 'No scan run')                      # an unscanned environment is listed as such
        self.assertEqual(other['Critical (open)'], '0')

    def test_a_project_report_in_turkish(self):
        _row, _data, payload = self.project_csv('tr')
        header, rows = parse(payload)
        self.assertEqual(header[0], 'Rapor no')
        self.assertIn('Kritik (açık)', header)
        self.assertIn('Kritik (toplam)', header)
        self.assertEqual(len(rows), 2)


if __name__ == '__main__':
    unittest.main()
