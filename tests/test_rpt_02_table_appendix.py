"""RPT-02-F2: threshold and measured 20,000-row appendix bounds.

That a small PDF stays byte-identical was shown once at delivery against the pre-appendix templates (plan
RPT-02-F2, 2026-10-30); a frozen copy of the templates would fail every later template change, so it is not kept."""
from copy import deepcopy
from io import BytesIO
import multiprocessing
import os
from pathlib import Path
import resource
import time
from unittest.mock import patch

from flask_babel import force_locale
from pypdf import PdfReader

from tests.test_rpt_01_scan_report_service import _Base


def _measure(view, pipe):
    from flask import Flask
    from flask_babel import Babel
    from services.scan_report_table_pdf import render_appendix
    app = Flask(__name__)
    app.config['BABEL_TRANSLATION_DIRECTORIES'] = str(Path(view['fonts_dir']).parents[1] / 'translations')
    Babel(app)
    try:
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        started = time.monotonic()
        with app.app_context(), force_locale('tr'):
            result = render_appendix(view)
        elapsed = time.monotonic() - started
        added_mb = (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - rss) / 1024
        pipe.send((len(result), elapsed, added_mb))
    except Exception as exc:
        pipe.send(('error', repr(exc)))
    finally:
        pipe.close()


# The target of RPT-02 is 60 seconds. A shared machine of a public CI is slower and says so in its workflow; memory and
# file size keep their bounds everywhere.
APPENDIX_SECONDS = int(os.environ.get('RPT02_APPENDIX_SECONDS') or 60)


class TableAppendixTest(_Base):
    def data(self, n=5, detail=False):
        from services import scan_report_service as svc
        data = svc.collect(self.scope(scan_tool=self.fortify, options={'min_severity': 'Info', 'detail': detail}))
        original = deepcopy(data['findings'][0])
        data['findings'] = [dict(original, id=i + 1, title=f'Finding {i + 1} ğüşıöç', category=None,
                                 location=f'src/file_{i + 1}.py') for i in range(n)]
        for position, row in enumerate(data['findings']):
            if not detail or position >= 300:
                row.pop('text', None)
        data['detailed'] = {'shown': min(n, 300), 'total': n} if detail else None
        data['counts'] = svc._counts(data['findings'])
        data['document']['generated_at'] = '2026-10-30T00:00:00'
        return data

    def test_threshold_switches_only_above_2500_and_comparisons_and_word_keep_their_limit(self):
        from services import scan_report_service as svc, scan_report_delta as delta
        from services.scan_report_table_pdf import render_appendix
        data = self.data(2500)
        with patch.object(svc.pisa, 'CreatePDF') as body, patch(
                'services.scan_report_table_pdf.render_appendix', wraps=render_appendix) as appendix:
            body.return_value.err = 0
            svc.render_pdf(data, 'en')
            appendix.assert_not_called()
        data = self.data(2501, detail=True)
        result = svc.render_pdf(data, 'tr')
        pages = PdfReader(BytesIO(result)).pages
        text = '\n'.join(p.extract_text() or '' for p in pages)
        self.assertIn('Ek D', text)
        self.assertIn('Ek D — Bulgular', str(PdfReader(BytesIO(result)).outline))
        self.assertIn('Finding 2501 ğüşıöç', text)
        self.assertIn('Ek D sayfa', pages[-1].extract_text())
        self.assertIn('Önem', pages[-1].extract_text())
        self.assertLess(len(result), 25 * 1024 * 1024)
        self.assertEqual(svc.row_limit('pdf'), 20000)
        self.assertEqual(svc.row_limit('docx'), 2500)
        self.assertEqual(delta._row_limit('pdf'), 2500)
        from types import SimpleNamespace
        with patch.object(delta, 'count_rows_delta', return_value=2501):
            with self.assertRaises(svc.ScopeTooLarge):
                delta.enqueue_delta(SimpleNamespace(membership='current'), self.user, fmt='pdf')

    def test_twenty_thousand_rows_fit_the_time_memory_and_file_bounds(self):
        from services import scan_report_service as svc
        with force_locale('tr'):
            view = svc._view(self.data(20000), 'tr')
        context = multiprocessing.get_context('spawn')
        parent, child = context.Pipe(duplex=False)
        process = context.Process(target=_measure, args=(view, child))
        process.start()
        child.close()
        try:
            self.assertTrue(parent.poll(APPENDIX_SECONDS + 5), f'20,000-row appendix exceeded its {APPENDIX_SECONDS}-second target')
            result = parent.recv()
            self.assertNotEqual(result[0], 'error', result)
            size, seconds, added_mb = result
            print(f'RPT02_APPENDIX rows=20000 seconds={seconds:.2f} added_mb={added_mb:.2f} bytes={size}', flush=True)
            self.assertLessEqual(seconds, APPENDIX_SECONDS)
            self.assertLessEqual(added_mb, 400)
            self.assertLessEqual(size, 25 * 1024 * 1024)
        finally:
            parent.close()
            if process.is_alive():
                import os
                import signal
                os.kill(process.pid, signal.SIGTERM)
            process.join(timeout=5)
