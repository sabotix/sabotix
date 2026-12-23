"""PROD-02-F2-3: the image drops the reportlab fonts the application never loads.

`.docker/Dockerfile` deletes `DarkGarden*` and every `*.pfb` under `reportlab/fonts/` before the notices are written.
What this file pins:

* the two real weekly PDFs (manager and developer, Turkish text) are drawn without opening any Type 1 or DarkGarden
  file, so the Dockerfile step cannot break them (an audit hook records each `open()` under `reportlab/fonts/`);
* the Dockerfile step deletes nothing the code reaches: the TrueType files and the licence file the notices read stay,
  and the step runs before the notices generator;
* the notices manifest names no deleted file, and the application code, the PDF templates and the scan report code
  still have no way to ask for a Type 1 file (the audit of the licence plan, section 13.4).

The scan report PDFs (plain and sealed) are drawn by `test_rpt_01_scan_report_service.py` and
`test_rpt_03_signing.py`; run them with the same files removed from the installed reportlab to see them work without.
"""
import fnmatch
import io
import os
import re
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

#: Files `open()`ed under reportlab/fonts/ while a watched block runs.
_OPENED: list[str] = []
_WATCH = [False]


def _audit(event, args):
    if _WATCH[0] and event == 'open' and isinstance(args[0], (str, bytes, os.PathLike)):
        path = os.fsdecode(args[0])
        if f'reportlab{os.sep}fonts{os.sep}' in path:
            _OPENED.append(path)


sys.addaudithook(_audit)


def _fonts_reached(callable_):
    """(result, [file names under reportlab/fonts/ opened while `callable_` ran])."""
    _OPENED.clear()
    _WATCH[0] = True
    try:
        result = callable_()
    finally:
        _WATCH[0] = False
    return result, sorted({os.path.basename(path) for path in _OPENED})


def _is_unused_font(name):
    return name.lower().endswith('.pfb') or name.startswith('DarkGarden')


def _dockerfile_patterns():
    """The `-name` patterns of the PROD-02-F2-3 step, and the Dockerfile text before and after that step."""
    text = (ROOT / '.docker' / 'Dockerfile').read_text(encoding='utf-8')
    start = text.index('# PROD-02-F2-3:')
    end = text.index('\n\n', start)
    step = text[start:end]
    return re.findall(r"-name '([^']+)'", step), text[:start], text[end:], step


class _PdfBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)

    @staticmethod
    def text_of(pdf):
        from pypdf import PdfReader
        return '\n'.join(page.extract_text() or '' for page in PdfReader(io.BytesIO(pdf)).pages)


class WeeklyPdfFontsTestCase(_PdfBase):

    def test_the_manager_weekly_pdf_with_turkish_text_opens_no_type_1_file(self):
        from services.report_service import ReportService
        activity = {'active': [{'name': 'Şule Öğüt', 'email': 'sule@örnek.example', 'role': 'Güvenlik Yöneticisi',
                                'last_login': datetime(2026, 10, 1), 'days_since': 3}],
                    'dormant': [], 'threshold_days': 30, 'total': 1}
        context = dict(
            metrics={'total_findings': 0, 'active_findings': 0, 'mitigated_findings': 0, 'critical_findings': 0,
                     'high_findings': 0, 'new_this_week': 0, 'closed_this_week': 0, 'onboarded_this_week': 0,
                     'net_this_week': 0, 'sla_breaches': 0, 'mttr_global': 0},
            top_improved=[], needs_attention=[], champs=[], needs_improving=[],
            total_projects=0, projects_with_critical=0, projects_with_breaches=0, clean_projects=0,
            severity_dist={'critical': 0, 'high': 0, 'medium': 0, 'low': 0},
            mttr=0, trend_chart_b64='', user_activity=activity, generated_at=datetime.now(timezone.utc))
        with self.app.test_request_context():
            pdf, reached = _fonts_reached(lambda: ReportService(self.app).render_manager_pdf(context))
        self.assertIsNotNone(pdf)
        self.assertTrue(pdf.startswith(b'%PDF'))
        self.assertEqual([name for name in reached if _is_unused_font(name)], [], reached)
        self.assertIn('Şule Öğüt', self.text_of(pdf))

    def test_the_developer_weekly_pdf_with_turkish_text_opens_no_type_1_file(self):
        from services.report_service import ReportService
        rows = [{'severity': 'Critical', 'title': 'Şifre sızıntısı: ığüöç İĞÜÖÇ', 'product_name': 'çözüm-api',
                 'age': 12, 'date': datetime(2026, 10, 1).date(), 'sla_class': 'breached', 'sla_label': 'AŞILDI'}]
        with self.app.test_request_context():
            pdf, reached = _fonts_reached(
                lambda: ReportService(self.app).generate_developer_report('Ayşe Öğüt', rows, rows))
        self.assertIsNotNone(pdf)
        self.assertTrue(pdf.startswith(b'%PDF'))
        self.assertEqual([name for name in reached if _is_unused_font(name)], [], reached)
        text = self.text_of(pdf)
        self.assertIn('Ayşe Öğüt', text)
        self.assertIn('Şifre sızıntısı', text)


class AuditHookTestCase(unittest.TestCase):

    def test_the_hook_sees_a_file_opened_under_reportlab_fonts(self):
        # The control for the two tests above: an empty answer there only means something if the hook can answer.
        import reportlab
        licence = Path(reportlab.__file__).parent / 'fonts' / 'bitstream-vera-license.txt'
        _text, reached = _fonts_reached(lambda: licence.read_text(encoding='utf-8'))
        self.assertEqual(reached, ['bitstream-vera-license.txt'])
        _text, reached = _fonts_reached(lambda: (ROOT / 'static' / 'fonts' / 'LICENSE-dejavu.txt').read_text())
        self.assertEqual(reached, [])


class DockerfileStepTestCase(unittest.TestCase):

    def test_the_step_names_only_darkgarden_and_pfb_files(self):
        patterns, _before, _after, _step = _dockerfile_patterns()
        self.assertEqual(sorted(patterns), sorted(['*.pfb', 'DarkGarden*'] * 2))

    def test_the_step_keeps_every_truetype_file_and_the_licence_the_notices_read(self):
        patterns, _before, _after, _step = _dockerfile_patterns()
        kept = ['Vera.ttf', 'VeraBI.ttf', 'VeraBd.ttf', 'VeraIt.ttf', 'hb-test.ttf', 'bitstream-vera-license.txt']
        for name in kept:
            self.assertFalse(any(fnmatch.fnmatch(name, pattern) for pattern in patterns), name)
        for name in ('DarkGardenMK.pfb', 'DarkGarden.sfd', 'DarkGardenMK.afm', 'DarkGarden-copying.txt',
                     '_a______.pfb', 'zx______.pfb', 'callig15.pfb'):
            self.assertTrue(any(fnmatch.fnmatch(name, pattern) for pattern in patterns), name)

    def test_the_step_runs_before_the_notices_are_written_and_checks_its_own_result(self):
        _patterns, before, after, step = _dockerfile_patterns()
        self.assertNotIn('third_party_notices.py', before)
        self.assertIn('third_party_notices.py', after)
        self.assertIn('COPY --from=builder /usr/local/lib/python3.13/site-packages', before)
        self.assertIn('-delete', step)
        self.assertIn('test -d "$fonts"', step)
        self.assertIn('test -z "$(find', step)
        self.assertIn('test -f "$fonts/Vera.ttf"', step)

    def test_the_notices_manifest_names_no_file_the_step_deletes(self):
        import json
        manifest = json.loads((ROOT / 'third_party' / 'manifest.json').read_text(encoding='utf-8'))
        for names in manifest['package_extra_files'].values():
            for relative in names:
                self.assertFalse(_is_unused_font(os.path.basename(relative)), relative)
        self.assertEqual(manifest['package_extra_files']['reportlab'], ['reportlab/fonts/bitstream-vera-license.txt'])
        self.assertNotIn('DarkGarden', json.dumps(manifest))


class NoTypeOneLookupTestCase(unittest.TestCase):
    """Nothing the application ships can ask reportlab for a Type 1 file (section 13.4 of the licence plan)."""

    CODE = ('app.py', 'services', 'routes', 'utils', 'models')
    TERMS = re.compile(r'\.pfb|DarkGarden|T1SearchPath|EmbeddedType1Face|findT1File|registerTypeFace|renderPM|textPaths',
                       re.IGNORECASE)

    def test_the_application_code_has_no_type_1_lookup(self):
        hits = []
        for entry in self.CODE:
            base = ROOT / entry
            for path in ([base] if base.is_file() else base.rglob('*.py')):
                for number, line in enumerate(path.read_text(encoding='utf-8', errors='replace').splitlines(), 1):
                    if self.TERMS.search(line):
                        hits.append(f'{path.relative_to(ROOT)}:{number}')
        self.assertEqual(hits, [])

    def test_the_pdf_templates_load_only_truetype_font_files(self):
        sources = []
        for path in (ROOT / 'templates' / 'reports').glob('*.html'):
            text = path.read_text(encoding='utf-8')
            sources += [(path.name, src) for src in re.findall(r'@font-face\s*\{[^}]*?src:\s*url\(([^)]*)\)', text)]
            self.assertNotRegex(text, r'(?i)\.(pfb|afm)\b', path.name)
        self.assertTrue(sources)
        for name, src in sources:
            self.assertRegex(src, r'\.ttf["\']?$', f'{name}: {src}')

    def test_the_scan_report_logo_is_raster_only_so_no_svg_is_drawn_to_a_bitmap(self):
        from services import scan_report_service
        self.assertEqual(scan_report_service._LOGO_TYPES, ('image/png', 'image/jpeg', 'image/gif'))
        for path in (ROOT / 'templates' / 'reports').glob('*.html'):
            self.assertNotRegex(path.read_text(encoding='utf-8'), r'(?i)\.svg\b|image/svg', path.name)


if __name__ == '__main__':
    unittest.main()
