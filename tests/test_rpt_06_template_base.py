"""RPT-06 part 3a: the shared PDF template base (`templates/reports/_scan_report_base.html`).

The environment report was split into a base (page setup, styles, macros, cover frame, document control, approval,
header and footer) and `scan_report.html`, which extends it. The split must not change a single printed word, so the
frozen RPT-01 template (`tests/fixtures/scan_report_rpt01_frozen.html`, a verbatim copy taken before the split) and the
new pair render the same data through the real `render_pdf` (xhtml2pdf, fonts, the locale) and the text of every page
is compared, in English and Turkish. The data is RPT-01's own sample world (`tests/test_rpt_01_scan_report_service`).

One deliberate difference from the verbatim copy (RPT-01-F3, 2026-10-09): the three conditions of the "Scan duration",
"Files scanned" and "Lines of code" rows read `m.get('...') not in (none, '')`, as the live template does. The copy's
`m.x is not none` is true for a missing key (Jinja's Undefined), so a run with no recorded metadata printed those rows
with an empty value; the empty cell is what broke the PDF on some page layouts. Everything else is as it was.

Second deliberate difference (2026-10-22, commit 40518d06): the frozen copy carries that commit's printed-text changes
to the live template, so the comparison keeps measuring the base/child split and not the later wording. The cover
lists each scanner once with its version (`scanners`); the approval block opens with the note that Reviewed by and
Approved by are completed by hand, and their cells carry signature lines; a stream heading, the scanner version row
and the "Runs covered" row follow the new rules (older-stream marker and note, "not recorded" for a Trivy report);
section 4 says findings are also placed by what they are (a third-party component) and Appendix A has the matching
row. No layout, style or macro is touched.

Third deliberate difference (2026-10-23, AUD-01 parts 1-2, commit f36fb671): the frozen copy numbers the approval
heading 1.1 and prints the `audit_sections` blocks (1.2 Scope and methodology, 1.3 How this report supports an audit)
after the approval table, exactly as the live base template does; and Appendix B's evidence rows print each row's own
scheme label (`e.scheme_label`: ISO/IEC 27001, PCI DSS, SOC 2, NIST SP 800-53, KVKK) as the live child template does.

Fourth deliberate difference (2026-11-04, TERM-01): the frozen copy words the scan-policy appendix as the live template does,
"Categories Excluded by the Scan Policy" and "excludes N categories", not "hidden"/"hides" (those categories are excluded by
policy, not hidden); the Turkish comes from one catalogue entry, so the two sides must carry the same msgid.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_rpt_01_scan_report_service import _Base  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FROZEN = os.path.join(ROOT, 'tests', 'fixtures', 'scan_report_rpt01_frozen.html')
BASE = os.path.join(ROOT, 'templates', 'reports', '_scan_report_base.html')
CHILD = os.path.join(ROOT, 'templates', 'reports', 'scan_report.html')

#: Everything the template can switch on: every appendix, the compliance mapping, grouping by category.
EVERYTHING = {'group_by': 'owasp2025', 'compliance': '1', 'regulatory_context': '1', 'appendix_b': True,
              'min_severity': 'Info', 'states': ['open', 'fixed', 'risk_accepted', 'false_positive', 'out_of_scope']}


def pages_of(pdf_bytes):
    import io
    from pypdf import PdfReader
    return [page.extract_text() or '' for page in PdfReader(io.BytesIO(pdf_bytes)).pages]


class TemplateBaseGoldenTestCase(_Base):

    def data(self, scanner='fortify', **opts):
        from services import scan_report_service as svc
        tool = self.fortify if scanner == 'fortify' else self.trivy
        report = svc.enqueue(self.scope(scan_tool=tool, options={'prepared_for': 'Ağrı Güvenlik İşleri', **opts}),
                             None, self.user)
        data = svc.collect(svc.scope_for_report(report))
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        return data

    def frozen_pages(self, data, language):
        """The same `render_pdf`, with the template name it asks for answered by the frozen copy."""
        from flask import render_template_string
        from services import scan_report_service as svc
        with open(FROZEN, encoding='utf-8') as handle:
            source = handle.read()

        def frozen(name, **view):
            self.assertEqual(name, 'reports/scan_report.html')
            return render_template_string(source, **view)
        with patch.object(svc, 'render_template', side_effect=frozen):
            return pages_of(svc.render_pdf(data, language))

    def split_pages(self, data, language):
        from services import scan_report_service as svc
        return pages_of(svc.render_pdf(data, language))

    def assert_same(self, data, language):
        before = self.frozen_pages(data, language)
        after = self.split_pages(data, language)
        self.assertGreater(len(before), 4)                   # a cover, contents, sections: not an empty render
        self.assertEqual(len(before), len(after), 'the page count changed')
        for number, (old, new) in enumerate(zip(before, after), start=1):
            self.assertEqual(old, new, f'page {number} ({language}) differs')
        for page in before + after:
            self.assertNotIn('2021', page)
        return after

    def test_the_default_fortify_report_is_unchanged(self):
        data = self.data()
        for language in ('en', 'tr'):
            with self.subTest(language=language):
                self.assert_same(data, language)

    def test_a_report_with_every_option_is_unchanged(self):
        data = self.data(**EVERYTHING)
        for language in ('en', 'tr'):
            with self.subTest(language=language):
                pages = self.assert_same(data, language)
                text = '\n'.join(pages)
                # the options were on: the parts that live in the child's body are in the output
                self.assertTrue('Compliance Mapping' in text or 'Uyum Eşlemesi' in text)
                self.assertTrue('Command Line and Warnings' in text or 'Komut satırı ve uyarılar' in text)

    def test_a_report_without_fortify_columns_is_unchanged(self):
        data = self.data(scanner='trivy')
        for language in ('en', 'tr'):
            with self.subTest(language=language):
                self.assert_same(data, language)

    def test_a_report_without_details_is_unchanged(self):
        data = self.data(detail=False, group_by='owasp2025')
        self.assert_same(data, 'en')


class TemplateBaseShapeTestCase(unittest.TestCase):
    """What the next templates (delta, portfolio) rely on, checked on the files."""

    def read(self, path):
        with open(path, encoding='utf-8') as handle:
            return handle.read()

    def test_the_environment_report_extends_the_base(self):
        self.assertIn("{% extends 'reports/_scan_report_base.html' %}", self.read(CHILD))

    def test_the_base_owns_the_macros_and_the_page_setup(self):
        base = self.read(BASE)
        for macro in ('nr', 'sev', 'owasp_code', 'state_cell', 'finding_rows', 'segments'):
            self.assertRegex(base, r'{% macro ' + macro + r'\(')
        self.assertIn('@page main', base)
        self.assertIn('<pdf:toc>', base)
        self.assertIn('id="headerContent"', base)
        child = self.read(CHILD)
        self.assertNotIn('{% macro', child)
        self.assertNotIn('<style>', child)

    def test_the_blocks_a_report_fills_are_in_the_base(self):
        base = self.read(BASE)
        child = self.read(CHILD)
        names = ('cover_subtitle', 'cover_scope_rows', 'cover_tiles', 'cover_note',
                 'control_scope_rows', 'body', 'definition_rows', 'extra_styles')
        for name in names:
            self.assertRegex(base, r'{% block ' + name + r' %}')
        for name in names[:-1]:                              # extra_styles is the hook the environment report skips
            self.assertRegex(child, r'{% block ' + name + r' %}')
        self.assertIn('{% set default_title = _(', child)

    def test_the_frozen_copy_is_the_template_the_split_started_from(self):
        frozen = self.read(FROZEN)
        self.assertIn('{% macro finding_rows', frozen)
        self.assertNotIn('{% extends', frozen)


if __name__ == '__main__':
    unittest.main()
