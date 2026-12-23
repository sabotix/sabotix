"""AUD-01 part 2: sections 1.2 "Scope and methodology" and 1.3 "How this report supports an audit" of every scan report.

PostgreSQL (`pg_support`), the real models, the real template and Word writer. What is checked: the snapshot carries
`scope_statement` (schema 6) in the four kinds of report; the scanners with their versions and dates; the expected
categories without a current scan, with the Scan coverage page's reasons; the fixed methodology and limitations; 1.3 is
always printed and says honestly whether the PDF is sealed, that a seal is not a qualified one, and what the report is
not; the Word file prints the same sections; `collect` pays at most two more statements.
"""
import io
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import test_rpt_01_scan_report_service as env_tests  # noqa: E402
from tests import test_rpt_06_delta_render as delta_tests  # noqa: E402
from tests import test_rpt_08_portfolio_render as portfolio_tests  # noqa: E402


def pdf_text(pdf):
    from pypdf import PdfReader
    return ' '.join(' '.join((page.extract_text() or '').split()) for page in PdfReader(io.BytesIO(pdf)).pages)


def docx_text(blob):
    from docx import Document
    doc = Document(io.BytesIO(blob))
    parts = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            parts += [cell.text for cell in row.cells]
    return ' '.join(' '.join(parts).split())


SEAL = {'subject_cn': 'Example Seal CA', 'serial': '1A2B', 'fingerprint_sha256': 'ab' * 32, 'tsa_host': None}


class _EnvironmentBase(env_tests._Base):

    def data(self, **opts):
        from services import scan_report_service as svc
        data = svc.collect(self.scope(options={'min_severity': 'Info', **opts}))
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        return data

    def text(self, data, language='en'):
        from services import scan_report_service as svc
        return pdf_text(svc.render_pdf(data, language))


class StatementTestCase(_EnvironmentBase):

    def test_the_snapshot_holds_the_scanners_and_the_gaps(self):
        from services import scan_report_service as svc
        data = self.data()
        self.assertEqual(data['schema'], 6)
        self.assertEqual(svc.SNAPSHOT_SCHEMA, 6)
        statement = data['scope_statement']
        self.assertTrue(statement['coverage'])
        (record,) = statement['environments']
        self.assertEqual((record['project'], record['name'], record['no_run']), ('rpt-project', 'Tag Release', False))
        scanners = {s['tool']: s for s in record['scanners']}
        self.assertEqual(scanners['Fortify Scan']['version'], '26.1.0.0059')
        self.assertEqual(scanners['Fortify Scan']['scan_date'], '2026-08-11')
        self.assertIn('Trivy Scan', scanners)
        gaps = {g['category']: g for g in record['gaps']}
        # The coverage policy expects SCA and Secrets by default; the Trivy scan is from August, long past the window.
        self.assertEqual(sorted(gaps), ['SCA', 'Secrets'])
        self.assertEqual((gaps['SCA']['status'], gaps['SCA']['last_success']), ('stale', '2026-08-12'))
        self.assertEqual(gaps['Secrets']['status'], 'none')
        self.assertEqual(statement['freshness_days'], 30)
        self.assertEqual(statement['expected'], ['SCA', 'Secrets'])

    def test_a_language_does_not_move_the_snapshot(self):
        from services import scan_report_service as svc
        data = self.data()
        before = svc.snapshot_hash(data)
        self.text(data, 'en')
        self.text(data, 'tr')
        self.assertEqual(before, svc.snapshot_hash(data))
        self.assertNotIn('Scope and methodology', repr(data['scope_statement']))

    def test_the_budget_is_two_statements(self):
        from models import db
        from services import scan_report_service as svc
        from tests import sql_counter
        scope = self.scope(options={'min_severity': 'Info'})
        svc.collect(scope)                                           # warm the settings and metadata
        with sql_counter.statements(db.engine, kinds=('select', 'with')) as with_statement:
            svc.collect(scope)
        with patch.object(svc.scan_report_audit, 'collect_scope_statement', return_value={}):
            with sql_counter.statements(db.engine, kinds=('select', 'with')) as without:
                svc.collect(scope)
        self.assertLessEqual(len(with_statement) - len(without), 2, (len(with_statement), len(without)))
        self.assertGreater(len(with_statement), len(without))

    def test_a_coverage_check_that_cannot_be_read_says_so(self):
        with patch('services.coverage_service.get_scan_coverage_matrix', side_effect=RuntimeError('boom')):
            data = self.data()
        self.assertFalse(data['scope_statement']['coverage'])
        self.assertEqual(data['scope_statement']['environments'][0]['gaps'], [])
        text = self.text(data)
        self.assertIn('The coverage check could not be read when this report was generated', text)
        self.assertNotIn('Every environment in this report has a current scan', text)

    def test_a_snapshot_without_the_statement_still_prints_the_fixed_text(self):
        data = self.data()
        del data['scope_statement']
        text = self.text(data)
        self.assertIn('were not recorded in its data', text)
        self.assertIn('Methodology', text)
        self.assertIn('How this report supports an audit', text)


class PdfTestCase(_EnvironmentBase):

    def test_the_english_sections(self):
        text = self.text(self.data())
        for word in ('1.1 Approval', '1.2 Scope and methodology', 'What was scanned',
                     'Environments in this report: 1. With at least one scan: 1.',
                     'rpt-project › Tag Release', 'Fortify Scan 26.1.0.0059 (Aug 11, 2026)',
                     'Findings listed: minimum severity Info;', 'What was not scanned',
                     'These environments or categories have no current scan under the coverage policy',
                     'rpt-project › Tag Release, SCA: The last successful scan, Aug 12, 2026, is older than 30 days.',
                     'rpt-project › Tag Release, Secrets: No scan of this category exists in this environment.',
                     'expected: SCA, Secrets; a scan is current when a verified scan finished within the last 30 days',
                     'Methodology', 'A finding is a scanner\'s result; this report does not state that a person verified it.',
                     'AI review reads a false-positive or risk-acceptance decision against the evidence',
                     'It can reopen a finding whose decision it finds unsupported; it never closes one.',
                     'automatic risk acceptance, awaiting-fix acceptance, the advisory content check',
                     'Limitations', 'This report is not a penetration test, an ASV external scan or a manual code review.',
                     '1.3 How this report supports an audit', 'What this report can show',
                     'What this report does not show', 'An ASV external scan (PCI DSS 11.3.2).',
                     'A penetration test (PCI DSS 11.4)', 'A qualified electronic seal. This report carries none.',
                     'Scope: section 1.2 lists the environments'):
            self.assertIn(word, text)

    def test_the_sections_sit_under_document_control_and_before_the_body(self):
        text = self.text(self.data())
        self.assertLess(text.index('1. Document control'), text.index('1.1 Approval'))
        self.assertLess(text.index('1.1 Approval'), text.index('1.2 Scope and methodology'))
        self.assertLess(text.index('1.2 Scope and methodology'), text.index('1.3 How this report supports an audit'))
        self.assertLess(text.index('1.3 How this report supports an audit'), text.rindex('2. Executive Summary'))

    def test_an_unsealed_pdf_says_so(self):
        text = self.text(self.data())
        self.assertIn('Origin and integrity: this PDF is not sealed.', text)
        self.assertIn('it does not show who issued it', text)
        self.assertNotIn('is electronically sealed on behalf of', text.split('1.3 How this report')[1])

    def test_a_sealed_pdf_says_the_seal_is_not_qualified(self):
        data = self.data()
        data['document']['seal'] = dict(SEAL)
        part = self.text(data).split('1.3 How this report supports an audit')[1]
        self.assertIn('this PDF is electronically sealed on behalf of', part)
        self.assertIn('(certificate Example Seal CA)', part)
        self.assertIn('It is not a qualified electronic seal.', part)
        self.assertNotIn('this PDF is not sealed', part)

    def test_the_control_mapping_line_follows_the_option(self):
        off = self.text(self.data()).split('1.3 How this report supports an audit')[1]
        self.assertIn('this report was generated without the control-mapping appendix', off)
        on = self.text(self.data(compliance=True)).split('1.3 How this report supports an audit')[1]
        self.assertIn('Control mapping: Appendix B relates the findings to the controls of two standards.', on)
        self.assertNotIn('without the control-mapping appendix', on)

    def test_the_scanner_filter_is_named(self):
        text = self.text(self._fortify_only())
        self.assertIn('This report lists the findings of one scanner only: Fortify Scan.', text)

    def _fortify_only(self):
        from services import scan_report_service as svc
        data = svc.collect(self.scope(scan_tool=self.fortify, options={'min_severity': 'Info'}))
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        return data

    def test_the_turkish_sections(self):
        text = self.text(self.data(), 'tr')
        for word in ('1.2 Kapsam ve yöntem', '1.3 Bu rapor denetimi nasıl destekler', 'Neler taranmadı',
                     'Sınırlılıklar'):
            self.assertIn(word, text)
        self.assertNotIn('Scope and methodology', text)
        self.assertNotIn('2021', text)


class WordTestCase(_EnvironmentBase):

    def docx(self, data, language='en'):
        from services import scan_report_service as svc
        return docx_text(svc.render_docx(data, language))

    def test_the_word_file_prints_the_same_sections(self):
        data = self.data()
        text = self.docx(data)
        for word in ('1.1 Approval', '1.2 Scope and methodology', 'Fortify Scan 26.1.0.0059 (Aug 11, 2026)',
                     'rpt-project › Tag Release, SCA: The last successful scan', 'Limitations',
                     '1.3 How this report supports an audit', 'An ASV external scan (PCI DSS 11.3.2).'):
            self.assertIn(word, text)

    def test_the_word_file_says_it_is_not_sealed_even_when_the_pdf_is(self):
        data = self.data()
        data['document']['seal'] = dict(SEAL)
        part = self.docx(data).split('1.3 How this report supports an audit')[1]
        self.assertIn('this Word file is an editable copy and is not sealed', part)
        self.assertNotIn('electronically sealed on behalf of', part)

    def test_the_words_are_the_pdfs(self):
        from services import scan_report_audit as audit
        from services import scan_report_service as svc
        data = self.data()
        from flask_babel import force_locale
        with force_locale('en'):
            view = svc._view(data, 'en')
            pdf = audit.build(view, audit.FMT_PDF)
            word = audit.build(view, audit.FMT_DOCX)
        self.assertEqual(pdf[0], word[0])                    # 1.2 is the same
        self.assertNotEqual(pdf[1], word[1])                 # 1.3 differs in its origin sentence only
        self.assertEqual(pdf[1]['blocks'][2]['items'][1:], word[1]['blocks'][2]['items'][1:])


class NoRunTestCase(_EnvironmentBase):

    def test_an_environment_with_no_scan_is_listed_with_no_category_lines(self):
        from models.native import NativeEnvironment
        from services import scan_report_audit as audit
        bare = NativeEnvironment(name='Bare', product_id=self.project.id)
        self.db.session.add(bare)
        self.db.session.commit()
        statement = audit.collect_scope_statement(self.db.session, [bare], {})
        (record,) = statement['environments']
        self.assertTrue(record['no_run'])
        self.assertTrue(record['gaps'])                       # every expected category is missing
        from flask_babel import force_locale
        with force_locale('en'):
            section = audit.scope_section({'scope_statement': statement, 'options': {}})
        lines = [b for b in section['blocks'] if b['t'] == 'ul'][0]['items']
        self.assertEqual(lines, ['rpt-project › Bare: no scan run.'])

    def test_a_long_list_is_cut_and_counted(self):
        from services import scan_report_audit as audit
        record = {'id': 1, 'project': 'p', 'name': 'e', 'no_run': False, 'scanners': [{'tool': 'T', 'version': None,
                                                                                           'scan_date': None}],
                  'gaps': [{'category': 'SAST', 'status': 'none', 'last_success': None, 'attempt_status': None,
                            'attempt_at': None, 'legacy_at': None}]}
        statement = {'coverage': True, 'freshness_days': 30, 'expected': ['SAST'],
                     'environments': [dict(record, id=i) for i in range(audit.GAP_LINES_MAX + 5)]}
        from flask_babel import force_locale
        with force_locale('en'):
            blocks = audit._not_scanned_blocks(statement)
        items = blocks[-1]['items']
        self.assertEqual(len(items), audit.GAP_LINES_MAX + 1)
        self.assertEqual(items[-1], '… and 5 more.')


class PortfolioTestCase(portfolio_tests._Render):

    def sections(self, scope, language='en'):
        data, pages = self.render(language, scope=scope)
        return data, ' '.join(' '.join(pages).split())

    def test_a_portfolio_report_has_both_sections_and_the_environments(self):
        data, text = self.sections(self.scope())
        self.assertEqual(data['schema'], 6)
        statement = data['scope_statement']
        self.assertEqual(len(statement['environments']), len(data['environments']))
        for word in ('1.2 Scope and methodology', '1.3 How this report supports an audit',
                     'Managed exceptions: this report counts the risk acceptances and false positives of each',
                     'This report is not a penetration test'):
            self.assertIn(word, text)
        self.assertNotIn('Control mapping', text.split('1.3 How this report')[1].split('Appendix')[0])

    def test_a_project_report_has_both_sections(self):
        data, text = self.sections(self.scope(self.beta, 'project'))
        self.assertEqual(data['kind'], 'project')
        self.assertIn('beta › Critical Env', text.split('1.3 How this report')[0].split('1.2 Scope and methodology')[1])
        self.assertIn('1.3 How this report supports an audit', text)

    def test_the_environments_without_a_run_are_named(self):
        data, text = self.sections(self.scope())
        unscanned = [e for e in data['scope_statement']['environments'] if e['no_run']]
        for env in unscanned:
            self.assertIn(f"{env['project']} › {env['name']}: no scan run.", text)


class DeltaTestCase(delta_tests._RenderBase):

    def test_a_comparison_has_both_sections(self):
        from services import scan_report_service as svc
        data = self.comparison(self.run_a, self.run_b)
        self.assertEqual(data['schema'], 6)
        self.assertEqual(len(data['scope_statement']['environments']), 1)
        text = ' '.join(delta_tests.pdf_text(svc.render_pdf(data, 'en')).split())
        for word in ('1.2 Scope and methodology', '1.3 How this report supports an audit',
                     'Origin and integrity: this PDF is not sealed.'):
            self.assertIn(word, text)
        self.assertNotIn('Control mapping', text.split('1.3 How this report')[1].split('2. ')[0])


if __name__ == '__main__':
    unittest.main()
