"""The weekly PDF reports take their <title> from the instance name (SITE_NAME), not a fixed product name.

The instance-branding rule: never hardcode a product name in a page <title>. Both reports are rendered by the
scheduler outside any request, so `ReportService` passes `site_name` itself. The HTML handed to xhtml2pdf is captured
and its <title> read.
"""
import os
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class _Result:
    err = 0


class ReportTitleTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.html = []

        def capture(source, dest=None, **_kw):
            self.html.append(source.getvalue().decode('utf-8'))
            return _Result()
        patcher = patch('services.report_service.pisa.CreatePDF', side_effect=capture)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _set_site_name(self, value):
        from services.branding_service import BrandingService
        from services.settings_service import SettingsService
        SettingsService().set('SITE_NAME', value)
        BrandingService.invalidate_cache()

    def _title(self):
        match = re.search(r'<title>(.*?)</title>', self.html[-1], re.S)
        return match.group(1).strip()

    def _developer(self):
        from services.report_service import ReportService
        ReportService().generate_developer_report('Dev', [], [])
        return self._title()

    def _manager(self):
        from services.report_service import ReportService
        ReportService().generate_pdf_report()
        return self._title()

    def test_the_titles_follow_site_name(self):
        from services.branding_service import DEFAULT_SITE_NAME
        self._set_site_name('')
        self.assertEqual(self._developer(), f'Developer Security Report — {DEFAULT_SITE_NAME}')
        self.assertEqual(self._manager(), f'Weekly Security Report — {DEFAULT_SITE_NAME}')

        self._set_site_name('Acme <Security>')
        self.assertEqual(self._developer(), 'Developer Security Report — Acme &lt;Security&gt;')
        self.assertEqual(self._manager(), 'Weekly Security Report — Acme &lt;Security&gt;')


if __name__ == '__main__':
    unittest.main()
