"""RPT-08 part 3: the project and portfolio report as a PDF (`templates/reports/scan_report_portfolio.html`,
`services/scan_report_portfolio.view`) and its way through the queue (`scan_report_jobs.process_report`).

PostgreSQL (`pg_support`), the real models and the real xhtml2pdf; the letters of the PDF are read back with pypdf.
The world is part 2's (`tests/test_rpt_08_portfolio_service._Portfolio`): portfolio `Atlas` with three projects, nine
environments, one of them never scanned. What is checked: the section headings in English and Turkish, the order of the
riskiest environments, the "no scan run" row, that the OWASP 2021 edition is named nowhere, an empty portfolio, the
project report, the optional detail section, the environments a frozen scope lost, and that a queued project and a
queued portfolio report both reach `ready` without being compared with an earlier report. The last class draws 40
environments of 500 rows and prints the time and memory.
"""
import datetime as dt
import gc
import io
import os
import re
import resource
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import test_rpt_08_portfolio_service as service_tests  # noqa: E402

_Portfolio = service_tests._Portfolio


def pdf_pages(pdf):
    from pypdf import PdfReader
    return [page.extract_text() or '' for page in PdfReader(io.BytesIO(pdf)).pages]


def between(text, start, end, *, last=False):
    """The part of `text` from `start` to the next `end`. `last` takes the last `start` (a heading that the table of
    contents names first)."""
    first = text.rindex(start) if last else text.index(start)
    return text[first:text.index(end, first)]


def without_hashes(text):
    """The page text without 32-hex runs: a SHA-256 can contain any four digits, '2021' included."""
    return re.sub(r'[0-9a-f]{32}', '', text)


class _Render(_Portfolio):

    def render(self, language, scope=None, **options):
        from services import scan_report_service as svc
        data = svc.collect_for(scope or self.scope(**options))
        pdf = svc.render_pdf(data, language)
        self.assertTrue(pdf.startswith(b'%PDF'))
        return data, pdf_pages(pdf)


class HeadingsTestCase(_Render):

    HEADINGS = {
        'en': ['Product Security Status Report', '2. Executive Summary', 'Riskiest environments',
               'Priority recommendations', '3. Environments', '4. OWASP Top 10 2025',
               'Most affected environments by category', '5. Highlighted Findings', 'Appendix A — Standards',
               'Appendix B — Definitions', 'Document control', 'Order of the riskiest environments'],
        'tr': ['Ürün güvenlik durum raporu', '2. Yönetici özeti', 'En riskli ortamlar', 'Öncelikli öneriler',
               '3. Ortamlar', '4. OWASP Top 10 2025', 'Kategoriye göre en çok etkilenen ortamlar',
               '5. Öne çıkan bulgular', 'Ek A — Standartlar', 'Ek B — Tanımlar', 'Belge kontrolü',
               'En riskli ortamların sırası'],
    }

    def test_the_sections_in_both_languages(self):
        for language, headings in self.HEADINGS.items():
            with self.subTest(language=language):
                _data, pages = self.render(language)
                text = re.sub(r'\s+', ' ', '\n'.join(pages))        # a long heading wraps in its cell
                self.assertGreater(len(pages), 5)
                for heading in headings:
                    self.assertIn(heading, text)
                self.assertNotIn('2021', without_hashes(text))

    def test_no_scan_run_is_a_row_of_its_own(self):
        for language, words in (('en', 'No scan run'), ('tr', 'Tarama koşusu yok')):
            with self.subTest(language=language):
                _data, pages = self.render(language)
                text = '\n'.join(pages)
                self.assertIn('Not scanned', text)
                row = re.search(r'alpha › Not scanned.{0,200}', text, re.S)
                self.assertIsNotNone(row)
                self.assertIn(words, row.group(0))

    def test_the_cover_names_the_scope(self):
        _data, pages = self.render('en')
        cover = pages[0]
        self.assertIn('Atlas', cover)
        self.assertIn('Product report', cover)
        self.assertIn('3 projects', cover)
        self.assertIn('9 environments', cover)
        self.assertIn('8 / 9', cover)                        # environments with a scan run
        self.assertIn('Worst risk level', cover)

    def test_the_document_control_has_the_scope(self):
        _data, pages = self.render('en')
        text = '\n'.join(pages)
        control = between(text, '1. Document control', 'Approval', last=True)
        self.assertIn('Atlas', control)
        self.assertIn('alpha, beta, gamma', control)
        self.assertIn('All environment types', control)
        self.assertIn('severity Medium and above', control)


class RiskiestTestCase(_Render):

    LABELS = ['beta › Critical Env', 'alpha › Zz Kev High', 'alpha › Plain High', 'beta › a-env', 'beta › b-env',
              'beta › Pen']

    def order_of(self, segment):
        found = [(segment.index(label), label) for label in self.LABELS if label in segment]
        return [label for _position, label in sorted(found)]

    def test_the_riskiest_table_follows_the_printed_rule(self):
        for language, start, end in (('en', 'Riskiest environments', 'Priority recommendations'),
                                     ('tr', 'En riskli ortamlar', 'Öncelikli öneriler')):
            with self.subTest(language=language):
                _data, pages = self.render(language)
                segment = between('\n'.join(pages), start, end)
                self.assertEqual(self.order_of(segment), self.LABELS)
                self.assertNotIn('Fixed Env', segment)           # nothing open: not a risky environment
                self.assertNotIn('Not scanned', segment)

    def test_the_view_carries_the_same_order_and_at_most_ten(self):
        from services import scan_report_portfolio as pf
        from services import scan_report_service as svc
        data = svc.collect_for(self.scope())
        view = pf.view(data, 'en')
        self.assertEqual([e['label'] for e in view['riskiest']], self.LABELS)
        self.assertEqual([e['rank'] for e in view['riskiest']], [1, 2, 3, 4, 5, 6])
        self.assertLessEqual(len(view['riskiest']), pf.PORTFOLIO_RISKIEST)
        # The table of every environment is by project and name instead.
        self.assertEqual([e['label'] for e in view['environments']][:4],
                         ['alpha › Not scanned', 'alpha › Plain High', 'alpha › Quiet', 'alpha › Zz Kev High'])
        self.assertTrue(next(e for e in view['environments'] if e['name'] == 'Not scanned')['no_run'])

    def test_more_than_ten_open_environments_list_ten(self):
        from services import scan_report_portfolio as pf
        for n in range(6):
            self.make_environment(self.gamma, f'Extra {n}', findings=[(f'extra {n}', 'High', {})])
        self.db.session.commit()
        _data, pages = self.render('en')
        segment = between('\n'.join(pages), 'Riskiest environments', 'Priority recommendations')
        self.assertEqual(len(re.findall(r'(?:alpha|beta|gamma) ›', segment)), pf.PORTFOLIO_RISKIEST)
        self.assertIn('beta › Critical Env', segment)
        self.assertNotIn('beta › Pen', segment)               # the eleventh by the rule

    def test_the_highlighted_findings_name_their_environment(self):
        _data, pages = self.render('en')
        text = '\n'.join(pages)
        highlighted = between(text, '5. Highlighted Findings', 'Appendix A', last=True)
        self.assertIn('kev high', highlighted)
        self.assertIn('alpha › Zz Kev High', highlighted)
        self.assertIn('KEV', highlighted)
        self.assertLess(highlighted.index('kev high'), highlighted.index('crit one'))
        self.assertNotIn('only low', highlighted)


class OtherScopesTestCase(_Render):

    def test_an_empty_portfolio_still_makes_a_document(self):
        from models.native import NativeProduct, NativeProject
        s = self.db.session
        quiet = NativeProduct(name='Quiet portfolio')
        s.add(quiet)
        s.flush()
        project = NativeProject(name='quiet-project', prod_type_id=quiet.id)
        s.add(project)
        s.flush()
        self.make_environment(project, 'Clean', findings=[])
        self.make_environment(project, 'Never', scan=False)
        s.commit()
        for language, none_open, no_run in (('en', 'No environment has an open finding', 'No scan run'),
                                            ('tr', None, 'Tarama koşusu yok')):
            with self.subTest(language=language):
                data, pages = self.render(language, scope=self.scope(quiet))
                text = '\n'.join(pages)
                self.assertEqual((data['counts']['total'], data['findings']), (0, []))
                self.assertGreater(len(pages), 4)
                self.assertIn('quiet-project › Never', text)
                self.assertIn(no_run, text)
                if none_open:
                    self.assertIn(none_open, text)
                    self.assertIn('No open finding matches the chosen scope and severity.', text)
                self.assertNotIn('2021', without_hashes(text))

    def test_a_project_report(self):
        data, pages = self.render('en', scope=self.scope(self.beta, 'project'))
        text = '\n'.join(pages)
        self.assertEqual(data['kind'], 'project')
        self.assertIn('Project Security Status Report', text)
        self.assertIn('Project report', pages[0])
        self.assertIn('Atlas › beta', pages[0])
        self.assertIn('beta › Critical Env', text)
        self.assertNotIn('alpha › Plain High', text)
        self.assertNotIn('Product Security Status Report', text)
        _data, tr_pages = self.render('tr', scope=self.scope(self.beta, 'project'))
        self.assertIn('Proje güvenlik durum raporu', '\n'.join(tr_pages))

    def test_a_chosen_title_replaces_the_default(self):
        from services import scan_report_portfolio as pf
        from services import scan_report_service as svc
        scope = pf.resolve_portfolio_scope(self.portfolio, 'portfolio', {'title': 'Quarterly status Q3'})
        data = svc.collect_for(scope)
        self.assertEqual(data['document']['title'], 'Quarterly status Q3')
        text = '\n'.join(pdf_pages(svc.render_pdf(data, 'en')))
        self.assertIn('Quarterly status Q3', text)

    def test_the_detail_section_is_opt_in(self):
        _data, plain = self.render('en')
        self.assertNotIn('Finding Details', '\n'.join(plain))
        data, pages = self.render('en', detail=True)
        text = '\n'.join(pages)
        self.assertIn('6. Finding Details', text)
        self.assertEqual(data['detailed']['shown'], len(data['findings']))
        self.assertIn('#1 · kev high', text)

    def test_what_a_frozen_scope_lost_is_said(self):
        from models.native import NativeEnvironment
        from services import scan_report_service as svc
        report = svc.enqueue(self.scope(), None, self.user)
        self.db.session.delete(self.db.session.get(NativeEnvironment, self.unscanned.id))
        self.db.session.commit()
        data = svc.collect_for(svc.scope_for_report(report))
        text = '\n'.join(pdf_pages(svc.render_pdf(data, 'en')))
        self.assertIn('Not in this report', text)
        self.assertIn('removed after the report was requested', text)
        self.assertIn(f'Environment #{self.unscanned.id}', text)
        self.assertEqual((data['document']['report_no'], data['document']['revision']), (report.report_no, 1))
        self.assertIn(report.report_no, text)

    def test_the_priority_recommendations_in_turkish(self):
        _data, pages = self.render('tr')
        text = '\n'.join(pages)
        advice = between(text, 'Öncelikli öneriler', '3. Ortamlar')
        self.assertIn('En riskli ortamlardan başlayın', advice)
        self.assertIn('Tarama koşusu olmayan ortam sayısı', advice)

    def test_html_is_escaped(self):
        from models.native import NativeProject
        hostile = NativeProject(name='<b>x</b>&y', prod_type_id=self.portfolio.id)
        self.db.session.add(hostile)
        self.db.session.flush()
        self.make_environment(hostile, '<i>env</i>', findings=[('<script>x</script>', 'Critical', {})])
        self.db.session.commit()
        _data, pages = self.render('en')
        text = '\n'.join(pages)
        self.assertIn('<script>x</script>', text)       # as letters, not as markup
        self.assertIn('<b>x</b>&y', text)


class QueueTestCase(_Render):
    """A queued project and a queued portfolio report go through `process_report` with the real collector and the real
    PDF, and a second one of the same kind never meets the comparison of a scheduled environment report."""

    def process(self, report):
        from models.native import NativeScanReport
        from services import scan_report_jobs as jobs
        with patch('services.email_service.send_scan_report_ready', return_value=True) as mail:
            result = jobs.process_report(report.id, 'worker-a')
        self.db.session.expire_all()
        return result, self.db.session.get(NativeScanReport, report.id), mail

    def request(self, **kw):
        from services import scan_report_service as svc
        return svc.enqueue(self.scope(**kw), None, self.user)

    def test_a_portfolio_report_reaches_ready(self):
        from services import scan_report_service as svc
        report = self.request()
        result, row, mail = self.process(report)
        self.assertEqual(result, 'ready')
        self.assertEqual((row.status, row.kind, row.attempts, row.error), ('ready', 'portfolio', 1, None))
        self.assertTrue(bytes(row.pdf_data).startswith(b'%PDF'))
        self.assertEqual(row.size_bytes, len(row.pdf_data))
        self.assertEqual(row.counts['by_state']['open'], 7)
        self.assertEqual(row.snapshot_schema, svc.SNAPSHOT_SCHEMA)
        self.assertIsNotNone(row.snapshot_sha256)
        text = '\n'.join(pdf_pages(bytes(row.pdf_data)))
        self.assertIn(report.report_no, text)
        self.assertIn('Zeynep Kaya', text)
        mail.assert_called_once()

    def test_a_project_report_reaches_ready_in_its_own_language(self):
        report = self.request(root=self.beta, kind='project', language='tr')
        result, row, _mail = self.process(report)
        self.assertEqual((result, row.kind, row.language), ('ready', 'project', 'tr'))
        text = '\n'.join(pdf_pages(bytes(row.pdf_data)))
        self.assertIn('Proje güvenlik durum raporu', text)
        self.assertIn('beta › Critical Env', text)

    def test_the_stored_snapshot_is_the_data_the_pdf_was_drawn_from(self):
        import gzip
        import json
        from sqlalchemy.orm import undefer
        from models.native import NativeScanReport
        from services import scan_report_service as svc
        report = self.request()
        _result, row, _mail = self.process(report)
        row = (self.db.session.query(NativeScanReport).options(undefer(NativeScanReport.snapshot_data))
               .filter_by(id=row.id).one())
        stored = json.loads(gzip.decompress(bytes(row.snapshot_data)))
        self.assertEqual(stored['kind'], 'portfolio')
        self.assertEqual(svc.snapshot_hash(stored), row.snapshot_sha256)

    def test_a_scope_the_collector_refuses_fails_for_good(self):
        from services import scan_report_portfolio as pf
        report = self.request()
        with patch.object(pf, 'PORTFOLIO_MAX_ROWS', 3):
            result, row, _mail = self.process(report)
        self.assertEqual((result, row.status), ('failed', 'failed'))
        self.assertIn('limit is 3', row.error)

    def test_a_portfolio_report_is_made_again_and_never_compared(self):
        first = self.request()
        self.assertEqual(self.process(first)[0], 'ready')
        second = self.request()
        result, row, _mail = self.process(second)
        self.assertEqual((result, row.status, row.revision), ('ready', 'ready', 2))
        self.assertTrue(bytes(row.pdf_data).startswith(b'%PDF'))
        self.assertEqual(row.snapshot_sha256, self.db.session.get(type(row), first.id).snapshot_sha256)

    def test_previous_ready_is_for_environment_reports_only(self):
        from types import SimpleNamespace
        from services import scan_report_jobs as jobs
        for kind in ('project', 'portfolio'):
            forged = SimpleNamespace(id=10, kind=kind, schedule_id=5)       # no query is made for these
            self.assertIsNone(jobs.previous_ready(self.db.session, forged))

    def test_an_environment_report_still_goes_through_collect(self):
        """The environment path is the one it was: `collect_for` hands an environment scope to `collect`."""
        from services import scan_report_service as svc
        report = svc.enqueue(svc.resolve_scope(self.plain), None, self.user)
        result, row, _mail = self.process(report)
        self.assertEqual((result, row.kind), ('ready', 'environment'))
        text = '\n'.join(pdf_pages(bytes(row.pdf_data)))
        self.assertIn('Application Security Scan Report', text)


class MeasurementTestCase(service_tests.MeasurementTestCase):
    """40 environments of 500 rows (the whole of `PORTFOLIO_MAX_ROWS`): the queue's way, collect, snapshot and draw.
    The figures are printed (`-s`); the plan's bound is 60 s and 500 MB."""

    test_forty_environments_of_five_hundred_rows = None      # part 2's measurement, not repeated here

    def test_forty_environments_through_the_queue(self):
        from models.dashboard import User
        from services import scan_report_jobs as jobs
        from services import scan_report_portfolio as pf
        from services import scan_report_service as svc
        portfolio = self.seed()
        user = User(id='u-big', name='Big Requester', email='big@example.com')
        user.role = 'sec_admin'
        self.db.session.add(user)
        self.db.session.commit()
        user = self.db.session.get(User, 'u-big')
        scope = pf.resolve_portfolio_scope(portfolio, 'portfolio', {'min_severity': 'Info', 'language': 'tr'})
        self.assertEqual(len(scope.environments), self.ENVIRONMENTS)
        report = svc.enqueue(scope, None, user)
        self.db.session.expire_all()
        gc.collect()
        before_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        started = time.perf_counter()
        with patch('services.email_service.send_scan_report_ready', return_value=True):
            result = jobs.process_report(report.id, 'worker-big')
        seconds = time.perf_counter() - started
        after_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        self.assertEqual(result, 'ready')
        from models.native import NativeScanReport
        self.db.session.expire_all()
        row = self.db.session.get(NativeScanReport, report.id)
        pdf = bytes(row.pdf_data)
        pages = pdf_pages(pdf)
        print('\nRPT08_RENDER_MEASURE environments=%d rows=%d seconds=%.1f maxrss_before_mb=%.0f maxrss_after_mb=%.0f '
              'pdf_kb=%.0f pages=%d' % (self.ENVIRONMENTS, self.ENVIRONMENTS * self.ROWS, seconds, before_kb / 1024,
                                        after_kb / 1024, len(pdf) / 1024, len(pages)))
        text = '\n'.join(pages)
        self.assertIn('env-39', text)
        self.assertNotIn('2021', without_hashes(text))
        self.assertLess(seconds, 60)
        # ru_maxrss is the process's peak so far: in a full-suite worker it carries earlier tests' peaks, so the
        # bound is on what this run added (the plan's 500 MB), as RPT-06's measurement does.
        self.assertLess((after_kb - before_kb) / 1024, 500)


if __name__ == '__main__':
    unittest.main()
