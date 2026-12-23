"""RPT-02 part 4 (K9 a): scan metadata of old manual scan imports, read afterwards from their stored receipts.

`services/scan_metadata_backfill.py` reads a receipt (`manual_scan_report.artifact_data`) through the parser's
`describe_report` and writes `n_test_import.scan_metadata` with one conditional UPDATE (`scan_metadata IS NULL`). What is
checked: Trivy and Semgrep receipts fill exactly the parser's keys plus the `backfill*` markers; nothing about the
findings, their hashes, observations, lifecycle events or the import's other columns changes, and `parse` is never
called; SBOM, rejected and already filled imports are left alone; an import filled meanwhile is not overwritten; two
runs at once write each import once; a receipt the parser reads nothing from, does not recognise or raises on is marked
and the job then ends; the time budget; the nightly job's pre-check, day claim, `job_run` and audit; and the scan
report printing "read afterwards" (environment and comparison PDFs, English and Turkish) while a document of markers
alone still reads as "not recorded".

Plan: internal plan RPT-02, section 3.2 and part 4.
"""
import datetime as dt
import io
import json
import os
import sys
import threading
import unittest
from unittest.mock import patch

from sqlalchemy import text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support  # noqa: E402
from tests.test_rpt_01_scan_report_service import _Base as _EnvironmentReportBase, pdf_text  # noqa: E402
from tests.test_rpt_06_delta_render import _RenderBase as _DeltaRenderBase, flat  # noqa: E402

FIXTURES = os.path.join(ROOT, 'tests', 'fixtures', 'parsers')
NOW = dt.datetime(2026, 10, 9, 1, 40, tzinfo=dt.timezone.utc)
NOW_ISO = '2026-10-09T01:40:00Z'


def _fixture(*parts):
    with open(os.path.join(FIXTURES, *parts), 'rb') as handle:
        return handle.read()


TRIVY_REPORT = _fixture('Trivy Scan', 'findings.json')
#: Semgrep's SARIF without anything for the metadata: the parser reads no key from it.
SEMGREP_PLAIN = _fixture('Semgrep', 'findings.sarif')


def _semgrep_with_run_details():
    """The committed Semgrep fixture with what a real Semgrep run writes about itself: its version and the run's
    start and end."""
    document = json.loads(SEMGREP_PLAIN)
    document['runs'][0]['tool']['driver']['semanticVersion'] = '1.95.0'
    document['runs'][0]['invocations'][0].update({'startTimeUtc': '2026-09-20T08:00:00Z',
                                                   'endTimeUtc': '2026-09-20T08:02:05Z'})
    return json.dumps(document).encode('utf-8')


SEMGREP_REPORT = _semgrep_with_run_details()


def _parser_meta(scan_type, payload, filename):
    """What the parser's own `describe_report` gives, capped as the import caps it."""
    from services.parsers import get_parser, scan_meta
    from models import db
    verdict = get_parser(scan_type, db.session).describe_report(io.BytesIO(payload), filename)
    return scan_meta.cap(verdict[3].get('scan_meta'))


class _BackfillBase(unittest.TestCase):

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        self.db = db
        self.addCleanup(db.session.remove)
        from services.migration_service import run_migrations
        run_migrations(self.app)             # the seeded settings, as tests/test_rpt_01_scan_metadata.py does
        self.build = 0

    # -- data ----------------------------------------------------------------------------------------------------

    def old_manual_import(self, scanner, payload, filename, *, report_kind=None, status='imported',
                          keep_metadata=False):
        """A real import of `payload` (findings, hashes, observations), its `scan_metadata` set back to SQL NULL as
        an import before migration 215 has it, and the manual scan job, task and receipt that delivered it."""
        from models.manual_scan import ManualScanJob, ManualScanReport, ManualScanTask
        from services.import_service import ImportService
        from services.manual_scan_service import REPORT_KINDS_BY_SCANNER, import_scan_type
        s = self.db.session
        self.build += 1
        imported = ImportService(s).import_scan(
            product_name='rpt02-product', project_name='rpt02-project', environment_name='dev',
            scan_type=import_scan_type(scanner), file_obj=io.BytesIO(payload), filename=filename,
            branch_tag='main', build_id=f'manual-{self.build}', service='manual-scan', close_old_findings=False,
            test_title=f'Manual Scan ({scanner})')
        s.commit()
        if not keep_metadata:
            s.execute(text('UPDATE n_test_import SET scan_metadata = NULL WHERE id = :id'), {'id': imported.id})
            s.commit()
        environment = imported.test.environment
        job = ManualScanJob(environment_id=environment.id, project_id=environment.product_id, ref='main',
                            commit_sha='a' * 40, status=ManualScanJob.STATUS_SUCCEEDED)
        s.add(job)
        s.flush()
        task = ManualScanTask(job_id=job.id, scanner=scanner)
        s.add(task)
        s.flush()
        receipt = ManualScanReport(
            job_id=job.id, task_id=task.id, attempt=0,
            report_kind=report_kind or REPORT_KINDS_BY_SCANNER[scanner][0], filename=filename,
            checksum_sha256='0' * 64, size_bytes=len(payload), artifact_data=payload.decode('utf-8', 'replace'),
            status=status, result_test_import_id=imported.id)
        s.add(receipt)
        s.commit()
        return imported.id

    def stored(self, import_id):
        from models.native import NativeTestImport
        self.db.session.expire_all()
        return self.db.session.get(NativeTestImport, import_id).scan_metadata

    def is_sql_null(self, import_id):
        return self.db.session.execute(text('SELECT scan_metadata IS NULL FROM n_test_import WHERE id = :id'),
                                       {'id': import_id}).scalar()

    def everything_but_the_metadata(self):
        """Findings with their identity and state, observations, lifecycle events, and every import column but
        `scan_metadata`."""
        from models.native import NativeFinding, NativeFindingLifecycleEvent, NativeFindingObservation, NativeTestImport
        s = self.db.session
        s.expire_all()
        findings = sorted((f.id, f.test_id, f.title, f.severity, f.hash_code, f.unique_id_from_tool, f.active,
                           f.mitigated, f.false_p, f.risk_accepted, f.out_of_scope, f.duplicate, f.under_review,
                           f.priority, f.risk_level) for f in s.query(NativeFinding))
        observations = sorted((o.id, o.finding_id, o.test_import_id, o.outcome, o.scan_date)
                              for o in s.query(NativeFindingObservation))
        events = s.query(NativeFindingLifecycleEvent).count()
        columns = [c.key for c in NativeTestImport.__table__.columns if c.key != 'scan_metadata']
        imports = sorted(tuple(str(getattr(i, key)) for key in columns) for i in s.query(NativeTestImport))
        return findings, observations, events, imports

    def run_backfill(self, **kw):
        from services import scan_metadata_backfill as backfill
        kw.setdefault('now', NOW)
        return backfill.run(self.db.session, **kw)


class BackfillTestCase(_BackfillBase):

    def test_trivy_and_semgrep_receipts_fill_exactly_the_parsers_keys_plus_the_markers(self):
        from services.parsers import scan_meta
        trivy = self.old_manual_import('Trivy', TRIVY_REPORT, 'trivy-report.json')
        semgrep = self.old_manual_import('Semgrep', SEMGREP_REPORT, 'semgrep-report.sarif')
        self.assertTrue(self.is_sql_null(trivy))
        counts = self.run_backfill()
        self.assertEqual((counts['read'], counts['empty'], counts['error'], counts['already']), (2, 0, 0, 0))
        markers = {'backfill_source': 'manual_scan_artifact', 'backfilled_at': NOW_ISO, 'backfill_result': 'read'}
        trivy_meta = _parser_meta('Trivy Scan', TRIVY_REPORT, 'trivy-report.json')
        semgrep_meta = _parser_meta('Semgrep SARIF', SEMGREP_REPORT, 'semgrep-report.sarif')
        self.assertEqual(set(trivy_meta), {'artifact_name', 'artifact_type', 'format_version', 'os'})
        self.assertEqual(semgrep_meta['tool_version'], '1.95.0')
        self.assertEqual(self.stored(trivy), {**trivy_meta, **markers})
        self.assertEqual(self.stored(semgrep), {**semgrep_meta, **markers})
        self.assertTrue(all(key.startswith('backfill') for key in markers))
        self.assertEqual(scan_meta.read_afterwards(self.stored(trivy)), NOW_ISO)
        self.assertTrue(scan_meta.recorded(self.stored(semgrep)))

    def test_findings_hashes_observations_and_states_do_not_change_and_nothing_is_parsed(self):
        from services.parsers.sarif import SARIFParser
        from services.parsers.trivy import TrivyParser
        self.old_manual_import('Trivy', TRIVY_REPORT, 'trivy-report.json')
        self.old_manual_import('Semgrep', SEMGREP_REPORT, 'semgrep-report.sarif')
        before = self.everything_but_the_metadata()
        self.assertTrue(before[0] and before[1], 'the imports made findings and observations')
        never = AssertionError('the backfill must not parse a report')
        with patch.object(TrivyParser, 'parse', side_effect=never), \
                patch.object(SARIFParser, 'parse', side_effect=never), \
                patch.object(TrivyParser, 'parse_report', side_effect=never), \
                patch.object(SARIFParser, 'parse_report', side_effect=never):
            counts = self.run_backfill()
        self.assertEqual(counts['read'], 2)
        self.assertEqual(self.everything_but_the_metadata(), before)

    def test_sbom_rejected_and_already_filled_imports_are_left_alone(self):
        from services import scan_metadata_backfill as backfill
        sbom = self.old_manual_import('Trivy', TRIVY_REPORT, 'sbom.json', report_kind='sbom')
        rejected = self.old_manual_import('Trivy', TRIVY_REPORT, 'rejected.json', status='rejected')
        filled = self.old_manual_import('Semgrep', SEMGREP_REPORT, 'semgrep.sarif', keep_metadata=True)
        kept = self.stored(filled)
        self.assertTrue(kept)
        self.assertFalse(backfill.has_work(self.db.session))
        self.assertEqual(backfill.candidates(self.db.session), [])
        counts = self.run_backfill()
        self.assertEqual(sum(counts[k] for k in ('read', 'empty', 'unreadable', 'error', 'already')), 0)
        self.assertTrue(self.is_sql_null(sbom))
        self.assertTrue(self.is_sql_null(rejected))
        self.assertEqual(self.stored(filled), kept)

    def test_an_import_filled_meanwhile_is_not_overwritten(self):
        """The candidate list was read before another writer filled the import: the UPDATE matches no row."""
        from services import scan_metadata_backfill as backfill
        trivy = self.old_manual_import('Trivy', TRIVY_REPORT, 'trivy-report.json')
        stale = backfill.candidates(self.db.session)
        self.assertEqual([row[1] for row in stale], [trivy])
        self.db.session.rollback()
        self.db.session.execute(text("UPDATE n_test_import SET scan_metadata = '{\"tool_version\": \"x\"}' "
                                             "WHERE id = :id"), {'id': trivy})
        self.db.session.commit()
        self.assertFalse(backfill.fill(self.db.session, trivy, {'backfill_result': 'read'}))
        self.db.session.commit()
        calls = iter([stale, []])
        with patch.object(backfill, 'candidates', side_effect=lambda *a, **k: next(calls)):
            counts = self.run_backfill()
        self.assertEqual((counts['already'], counts['read']), (1, 0))
        self.assertEqual(self.stored(trivy), {'tool_version': 'x'})

    def test_two_runs_at_once_write_each_import_once(self):
        """Two schedulers that both passed the day's claim: both read the same candidates and the same file, and
        both try to write. The conditional UPDATE lets exactly one of them."""
        from services import scan_metadata_backfill as backfill
        imports = [self.old_manual_import('Trivy', TRIVY_REPORT, 'a.json'),
                   self.old_manual_import('Semgrep', SEMGREP_REPORT, 'b.sarif')]
        self.db.session.remove()
        barrier = threading.Barrier(2, timeout=30)
        real_read = backfill.read_metadata
        first_read = {}

        def read_together(session, scanner, artifact, filename):
            # Both runs hold their first file before either writes it.
            if not first_read.setdefault(threading.get_ident(), False):
                first_read[threading.get_ident()] = True
                barrier.wait()
            return real_read(session, scanner, artifact, filename)

        results, errors = [], []

        def one_run():
            with self.app.app_context():
                try:
                    results.append(backfill.run(self.db.session, now=NOW))
                except Exception as exc:     # pragma: no cover - reported below
                    errors.append(exc)
                finally:
                    self.db.session.remove()

        with patch.object(backfill, 'read_metadata', side_effect=read_together):
            threads = [threading.Thread(target=one_run) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(60)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 2)
        self.assertEqual(sum(r['read'] for r in results), len(imports))
        self.assertGreaterEqual(sum(r['already'] for r in results), 1)
        for import_id in imports:
            self.assertEqual(self.stored(import_id)['backfill_result'], 'read')

    def test_unreadable_receipts_are_marked_and_the_job_ends(self):
        from services import scan_metadata_backfill as backfill
        from services.parsers import scan_meta
        from services.parsers.trivy import TrivyParser
        empty = self.old_manual_import('Semgrep', SEMGREP_PLAIN, 'plain.sarif')
        unreadable = self.old_manual_import('Trivy', TRIVY_REPORT, 'garbled.json')
        raising = self.old_manual_import('Trivy', TRIVY_REPORT, 'raises.json')
        from models.manual_scan import ManualScanReport
        self.db.session.query(ManualScanReport).filter_by(result_test_import_id=unreadable).update(
            {'artifact_data': 'this is not a Trivy report {'})
        self.db.session.commit()
        real_describe = TrivyParser.describe_report

        def describe(parser, file_obj, filename):
            if filename == 'raises.json':
                raise RuntimeError('parser broke with secret-looking text glpat-123')
            return real_describe(parser, file_obj, filename)

        with patch.object(TrivyParser, 'describe_report', autospec=True, side_effect=describe):
            counts = self.run_backfill()
        self.assertEqual((counts['read'], counts['empty'], counts['unreadable'], counts['error']), (0, 1, 1, 1))
        self.assertEqual(self.stored(empty), {'backfill_source': 'manual_scan_artifact', 'backfilled_at': NOW_ISO,
                                              'backfill_result': 'empty'})
        self.assertEqual(self.stored(unreadable)['backfill_result'], 'unreadable')
        errored = self.stored(raising)
        self.assertEqual(errored['backfill_result'], 'error')
        self.assertTrue(errored['backfill_error_ref'])
        self.assertNotIn('glpat', json.dumps(errored))
        for import_id in (empty, unreadable, raising):
            self.assertFalse(scan_meta.recorded(self.stored(import_id)))
            self.assertIsNone(scan_meta.read_afterwards(self.stored(import_id)))
        # Nothing is left: the job's pre-check says so and a second run writes nothing.
        self.assertFalse(backfill.has_work(self.db.session))
        again = self.run_backfill()
        self.assertEqual(sum(again[k] for k in ('read', 'empty', 'unreadable', 'error', 'already')), 0)

    def test_the_time_budget_ends_a_run_and_the_next_run_goes_on(self):
        imports = [self.old_manual_import('Trivy', TRIVY_REPORT, f'{n}.json') for n in range(3)]
        ticks = iter(range(0, 10_000, 100))
        first = self.run_backfill(batch=2, max_seconds=50, clock=lambda: next(ticks))
        self.assertEqual(first['read'], 1)
        self.assertIsNotNone(self.stored(imports[0]))
        self.assertTrue(self.is_sql_null(imports[1]))
        rest = self.run_backfill(batch=2)
        self.assertEqual(rest['read'], 2)
        self.assertEqual((rest['first_import'], rest['last_import']), (imports[1], imports[2]))


class DailyJobTestCase(_BackfillBase):

    def job_runs(self):
        from models.dashboard import ScheduledJobRun
        from services.scan_metadata_backfill import JOB_NAME
        return self.db.session.query(ScheduledJobRun).filter_by(job_name=JOB_NAME).all()

    def claim(self):
        from models.dashboard import ScheduledJobClaim
        from services.scan_metadata_backfill import JOB_NAME
        return self.db.session.get(ScheduledJobClaim, JOB_NAME)

    def test_with_nothing_to_fill_the_job_takes_no_claim_and_records_nothing(self):
        from services import scan_metadata_backfill as backfill
        self.old_manual_import('Trivy', TRIVY_REPORT, 'filled.json', keep_metadata=True)
        self.assertIsNone(backfill.run_daily(self.db.session, now=NOW))
        self.assertIsNone(self.claim())
        self.assertEqual(self.job_runs(), [])

    def test_one_run_a_day_recorded_and_audited(self):
        from models.dashboard import AuditLog
        from services import scan_metadata_backfill as backfill
        first = self.old_manual_import('Trivy', TRIVY_REPORT, 'trivy.json')
        counts = backfill.run_daily(self.db.session, now=NOW)
        self.assertEqual(counts['read'], 1)
        self.assertEqual(self.claim().last_run_date, NOW.date())
        runs = self.job_runs()
        self.assertEqual([r.status for r in runs], ['success'])
        audit = self.db.session.query(AuditLog).filter_by(action=backfill.AUDIT_ACTION).all()
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0].actor_type, 'system')
        self.assertEqual(audit[0].target_id, f'{first}-{first}')
        self.assertIn('read 1', audit[0].detail)
        # Same day, new work: the day is claimed, so the second scheduler does nothing.
        later = self.old_manual_import('Trivy', TRIVY_REPORT, 'later.json')
        self.assertIsNone(backfill.run_daily(self.db.session, now=NOW + dt.timedelta(minutes=5)))
        self.assertTrue(self.is_sql_null(later))
        self.assertEqual(len(self.job_runs()), 1)
        # The next day it is filled.
        self.assertEqual(backfill.run_daily(self.db.session, now=NOW + dt.timedelta(days=1))['read'], 1)
        self.assertEqual(len(self.job_runs()), 2)

    def test_the_scheduler_registers_the_job_on_the_timetable(self):
        from services import job_health_service as health
        from services import schedule
        self.assertEqual(schedule.TIMETABLE['scan_metadata_backfill_job'].runs, ('scan_metadata_backfill',))
        self.assertEqual(schedule.clock('scan_metadata_backfill_job'), '04:30')
        self.assertIn('scan_metadata_backfill', health.KNOWN_DAILY_JOBS)
        self.assertIn('scan_metadata_backfill', health.CONDITIONAL_JOBS)


MARKERS_READ = {'backfill_source': 'manual_scan_artifact', 'backfilled_at': '2026-10-09T01:40:00Z',
                'backfill_result': 'read'}
MARKERS_EMPTY = {'backfill_source': 'manual_scan_artifact', 'backfilled_at': '2026-10-09T01:40:00Z',
                 'backfill_result': 'empty'}


class EnvironmentReportTestCase(_EnvironmentReportBase):
    """The environment report prints where read-afterwards details came from, and nothing for markers alone."""

    def data(self):
        from services import scan_report_service as svc
        report = svc.enqueue(self.scope(scan_tool=self.fortify, options={'prepared_for': 'Ağrı Güvenlik İşleri'}),
                             None, self.user)
        data = svc.collect(svc.scope_for_report(report))
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        return report, data

    def test_read_afterwards_is_printed_in_english_and_turkish(self):
        from services import scan_report_service as svc
        self.new_import.scan_metadata = {**self.new_import.scan_metadata, **MARKERS_READ}
        self.db.session.commit()
        _report, data = self.data()
        self.assertEqual(data['streams'][0]['scan_metadata']['backfill_result'], 'read')
        english = flat(pdf_text(svc.render_pdf(data, 'en')))
        self.assertIn('Source of the scan details', english)
        self.assertIn('Read afterwards from the scanned file on Oct 9, 2026', english)
        turkish = flat(pdf_text(svc.render_pdf(data, 'tr')))
        self.assertIn('sonradan okundu', turkish)
        self.assertIn('9 Eki 2026', turkish)
        self.assertIn('26.1.0.0059', english)                 # the details themselves are still printed

    def test_metadata_recorded_at_import_says_nothing_about_a_source(self):
        from services import scan_report_service as svc
        _report, data = self.data()
        english = flat(pdf_text(svc.render_pdf(data, 'en')))
        self.assertNotIn('Read afterwards', english)
        self.assertNotIn('Source of the scan details', english)

    def test_markers_alone_are_not_recorded_metadata(self):
        from services import scan_report_service as svc
        report, data = self.data()
        self.assertEqual(svc.runs_without_scan_metadata(report), 0)
        self.new_import.scan_metadata = dict(MARKERS_EMPTY)
        self.db.session.commit()
        self.assertEqual(svc.runs_without_scan_metadata(report), 1)
        _report, data = self.data()
        # The HTML handed to xhtml2pdf, not the PDF: the RPT-01 sample world without its run's scan metadata does not
        # lay out (a LayoutError of reportlab, with or without the markers; reported to the organizer separately).
        html = []

        def capture(source, dest=None, **_kw):
            html.append(source.getvalue().decode('utf-8'))
            return type('Result', (), {'err': 0})()
        with patch('services.scan_report_service.pisa.CreatePDF', side_effect=capture):
            svc.render_pdf(data, 'en')
        self.assertNotIn('Read afterwards', html[0])
        self.assertNotIn('Source of the scan details', html[0])
        self.assertIn('Not recorded', html[0])


class ComparisonReportTestCase(_DeltaRenderBase):

    def test_read_afterwards_is_printed_under_the_runs_in_english_and_turkish(self):
        self.run_b.scan_metadata = {'tool_version': '26.1', **MARKERS_READ}
        self.db.session.commit()
        data = self.comparison(self.run_a, self.run_b)
        english = flat(self.text(data, 'en'))
        self.assertIn(f'The scan details of scan run {self.run_b.id} were read afterwards from the scanned file on '
                      f'Oct 9, 2026.', english)
        turkish = flat(self.text(data, 'tr'))
        self.assertIn('sonradan okundu', turkish)
        self.assertNotIn(f'scan run {self.run_a.id} were read afterwards', english)

    def test_a_comparison_without_backfilled_runs_says_nothing(self):
        text = flat(self.text(self.comparison(self.run_a, self.run_b), 'en'))
        self.assertNotIn('read afterwards', text)


if __name__ == '__main__':
    unittest.main()
