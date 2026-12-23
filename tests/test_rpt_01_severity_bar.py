"""RPT-01-F2: the executive-summary severity bars of the environment report with a very uneven spread.

xhtml2pdf raises (negative availWidth) when a table nested in a cell is narrower than about 16 percent of the cell,
so 1 Critical beside 100 Medium used to make a real report fail to render. The bars are now cells of the row itself
(as in the portfolio report, RPT-08 part 3).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_rpt_01_scan_report_service import _Base  # noqa: E402
from tests.test_rpt_06_template_base import pages_of  # noqa: E402


class SeverityBarTestCase(_Base):

    def data(self, by_severity):
        from services import scan_report_service as svc
        report = svc.enqueue(self.scope(options={'prepared_for': 'Ağrı Güvenlik İşleri'}), None, self.user)
        data = svc.collect(svc.scope_for_report(report))
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        data['counts']['by_severity'] = {sev: by_severity.get(sev, 0) for sev in svc.SEVERITIES}
        data['counts']['total'] = sum(data['counts']['by_severity'].values())
        return data

    def test_one_critical_beside_a_hundred_medium_renders(self):
        from services import scan_report_service as svc
        data = self.data({'Critical': 1, 'Medium': 100, 'Low': 3})
        for language in ('en', 'tr'):
            with self.subTest(language=language):
                pdf = svc.render_pdf(data, language)
                self.assertTrue(pdf.startswith(b'%PDF'))
                text = '\n'.join(pages_of(pdf))
                self.assertIn('1 (1%)', text)
                self.assertIn('100 (96%)', text)

    def test_one_in_a_thousand_renders(self):
        from services import scan_report_service as svc
        data = self.data({'Critical': 1, 'High': 2, 'Medium': 1000})
        self.assertTrue(svc.render_pdf(data, 'en').startswith(b'%PDF'))

    def test_every_bar_is_cells_of_its_row_that_add_up_to_the_column(self):
        from services import scan_report_service as svc
        view = svc._view(self.data({'Critical': 1, 'High': 50, 'Medium': 100}), 'en')
        by_severity = {b['severity']: b for b in view['bars']}
        self.assertEqual(by_severity['Medium']['fill'], 64)
        self.assertEqual(by_severity['Medium']['rest'], 0)
        self.assertGreaterEqual(by_severity['Critical']['fill'], 2)
        self.assertEqual(by_severity['Low']['fill'], 0)             # nothing: no bar
        for bar in view['bars']:
            self.assertEqual(bar['fill'] + bar['rest'], 64)
