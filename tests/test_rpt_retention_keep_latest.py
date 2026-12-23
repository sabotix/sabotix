"""Report retention, 2026-10-24 owner decision: files are kept 90 days by default and the latest 3 of each report scope
are never removed for their age (`SCAN_REPORT_KEEP_LATEST`, 0 = age only). The age rule itself is in
`tests/test_rpt_02_retention.py`; this file is the floor, the scope key and the cost of the one-pass prune.

Every test builds ready report rows directly (a file, a generated_at) in the RPT-01 test world and runs the nightly
prune at 04:20 Turkey time on 2026-11-01 (`NOW`).
"""
import datetime as dt
import hashlib
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.test_rpt_01_scan_report_routes import _Base  # noqa: E402

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 11, 1, 1, 20, tzinfo=UTC)
NOW_NAIVE = NOW.replace(tzinfo=None)
DAYS = 'SCAN_REPORT_FILE_RETENTION_DAYS'
KEEP = 'SCAN_REPORT_KEEP_LATEST'


def ago(days, hours=0):
    return NOW_NAIVE - dt.timedelta(days=days, hours=hours)


class _KeepBase(_Base):

    def setUp(self):
        super().setUp()
        from models import db
        from models.native import NativeProduct, NativeScanReport, NativeScanTool
        with self.app.app_context():
            # The world's own reports are not part of these scopes.
            db.session.query(NativeScanReport).delete()
            tool2 = NativeScanTool(name='Trivy Scan', category='sca')
            db.session.add(tool2)
            db.session.commit()
            self.tool2 = tool2.id
            self.portfolio1, self.portfolio2 = [
                row.id for row in db.session.query(NativeProduct).order_by(NativeProduct.id).all()]

    # -- settings ------------------------------------------------------------------------------------------------

    def settings(self, days=None, keep=None):
        service = self.app.config['SETTINGS_SERVICE']
        with self.app.app_context():
            if days is not None:
                service.set(DAYS, str(days))
            if keep is not None:
                service.set(KEEP, str(keep))

    # -- rows ----------------------------------------------------------------------------------------------------

    def mk(self, generated_at, *, kind='environment', environment='e1', project=None, portfolio=None, tool='tool',
           fmt='pdf', schedule_id=None, scope_json=None, pruned=False):
        """One ready report row with a file. `environment` names an attribute of the test world ('e1', 'e1b', 'e2')
        or is None; `tool` likewise ('tool', 'tool2') or None."""
        from models import db
        from models.native import NativeScanReport
        body = b'file of ' + str(generated_at).encode()
        with self.app.app_context():
            row = NativeScanReport(
                report_no=NativeScanReport.next_report_no(db.session), revision=1, kind=kind,
                environment_id=getattr(self, environment) if environment else None,
                project_id={'p1': self.p1, 'p2': self.p2}.get(project),
                product_type_id={'1': self.portfolio1, '2': self.portfolio2}.get(portfolio),
                scan_tool_id=getattr(self, tool) if tool else None, language='en', options={'run': 'latest'},
                status='ready', format=fmt, schedule_id=schedule_id, scope_json=scope_json,
                pdf_data=None if pruned else body, pdf_sha256=hashlib.sha256(body).hexdigest(), size_bytes=len(body),
                snapshot_sha256='c' * 64, generated_at=generated_at, finished_at=generated_at,
                pruned_at=NOW_NAIVE - dt.timedelta(days=1) if pruned else None)
            if scope_json is not None:
                row.scope_json = scope_json
            db.session.add(row)
            db.session.commit()
            return row.id

    def pack(self, generated_at, projects, environments, **extra):
        return self.mk(generated_at, kind='evidence_pack', environment=None, tool=None, fmt='zip',
                       scope_json={'project_ids': projects, 'environment_ids': environments,
                                   'period_from': '2026-01-01', 'period_to': '2026-06-30'}, **extra)

    def schedule(self, environment='e1', cadence='weekly'):
        from models import db
        from models.native import NativeScanReportSchedule
        with self.app.app_context():
            row = NativeScanReportSchedule(environment_id=getattr(self, environment), project_id=self.p1,
                                           cadence=cadence, weekday=0 if cadence == 'weekly' else None,
                                           day_of_month=None if cadence == 'weekly' else 1, options={'run': 'latest'})
            db.session.add(row)
            db.session.commit()
            return row.id

    def held(self, ids):
        """The ids among `ids` that still hold a file."""
        from models import db
        from models.native import NativeScanReport
        with self.app.app_context():
            db.session.expire_all()
            return {row_id for (row_id,) in db.session.query(NativeScanReport.id)
                    .filter(NativeScanReport.id.in_(ids), NativeScanReport.pdf_data.isnot(None))}

    def run_daily(self):
        from models import db
        from services import scan_report_retention
        with self.app.app_context():
            return scan_report_retention.run_daily(db.session, now=NOW)

    def prune(self, **kwargs):
        from models import db
        from services import scan_report_retention
        with self.app.app_context():
            kwargs.setdefault('days', 30)
            kwargs.setdefault('now', NOW)
            return scan_report_retention.prune(db.session, **kwargs)


class DefaultsTestCase(_KeepBase):

    def test_defaults_bounds_and_descriptions(self):
        from services import scan_report_retention as retention
        from services import setting_registry as registry
        days, keep = registry.spec_for(DAYS), registry.spec_for(KEEP)
        self.assertEqual((days.type, days.default, days.minimum, days.maximum), ('int', 90, 0, 3650))
        self.assertEqual((keep.type, keep.default, keep.minimum, keep.maximum), ('int', 3, 0, 50))
        self.assertEqual(keep.maximum, retention.KEEP_LATEST_MAX)
        self.assertEqual((keep.group, keep.edit_role, keep.effect, keep.confirm),
                         (('mail', 'Scan reports'), 'admin', 'next_job', True))
        self.assertEqual(keep.confirm_text, 'services.scan_report_retention:confirm_text_keep_latest')
        self.assertTrue(keep.warning)
        with self.app.test_request_context():
            self.assertIn('90', str(days.help))
            self.assertIn('0 keeps every file', str(days.help))
            self.assertIn('3 by default', str(keep.help))
            for word in ('environment', 'comparisons', 'project', 'portfolio', 'schedule', 'evidence pack'):
                self.assertIn(word, str(keep.help))
            with self.assertRaises(registry.SettingValueError):
                registry.parse(keep, '51')
            with self.assertRaises(registry.SettingValueError):
                registry.parse(keep, '-1')
            self.assertEqual(registry.parse(keep, '0'), 0)
        with self.app.app_context():
            self.assertEqual((retention.retention_days(), retention.keep_latest()), (90, 3))

    def test_the_settings_page_shows_both_settings_together(self):
        page = self.client_as('rpt-admin').get('/config/settings/mail').get_data(as_text=True)
        self.assertIn(f'name="{DAYS}"', page)
        self.assertIn(f'name="{KEEP}"', page)
        self.assertLess(page.index(f'name="{DAYS}"'), page.index(f'name="{KEEP}"'))
        self.assertIn('Always keep the latest report files', page)
        self.assertIn('Keep report files for (days)', page)

    def test_an_unreadable_floor_removes_nothing(self):
        old = [self.mk(ago(100 + i)) for i in range(5)]
        for value in ('x', '51', '-1', ''):
            with self.subTest(value=value), patch.dict(os.environ, {KEEP: value}):
                from services import scan_report_retention as retention
                with self.app.app_context():
                    self.assertIsNone(retention.keep_latest())
                self.assertIsNone(self.run_daily())
        self.assertEqual(self.held(old), set(old))

    def test_the_confirmations_count_with_the_floor(self):
        from models import db
        from services import scan_report_retention as retention
        for i in range(5):
            self.mk(ago(100 + i))
        with self.app.test_request_context():
            # Retention 90 days, floor 3 in force: 2 of the 5 would go (only those older than the cut-off count; the
            # clock of this test is the real one, so ask the service what it counts and compare with the floor).
            with self.app.app_context():
                cutoff = retention.cutoff_for(30)
                self.assertEqual(retention.count_candidates(db.session, cutoff, 3),
                                 retention.count_candidates(db.session, cutoff, 0) - 3)
            self.assertIn('except the latest 3 of each report', retention.confirm_text('30'))
            self.assertIn('except the latest 1 of each report', retention.confirm_text_keep_latest('1'))
            self.assertNotIn('except the latest', retention.confirm_text_keep_latest('0'))
            self.assertIsNone(retention.confirm_text_keep_latest('51'))
            self.assertIsNone(retention.confirm_text_keep_latest('x'))
            self.settings(days=0)
            self.assertIn('changes nothing yet', retention.confirm_text_keep_latest('1'))


class KeepLatestRunTestCase(_KeepBase):

    def test_default_90_days_and_the_latest_3_survive_although_old(self):
        """Defaults, nothing stored: the newest is 80 days old (inside 90 days), the other four are older. Ranks 2 and 3
        are old but inside the floor; ranks 4 and 5 go."""
        ids = [self.mk(ago(age)) for age in (80, 100, 101, 102, 103)]
        stats = self.run_daily()
        self.assertEqual((stats['pruned'], stats['days'], stats['keep'], stats['remaining']), (2, 90, 3, 0))
        self.assertEqual(self.held(ids), set(ids[:3]))
        self.assertEqual(stats['cutoff'], NOW_NAIVE - dt.timedelta(days=90))

    def test_the_floor_counts_files_by_generated_at_not_by_id_or_row_order(self):
        newest_last = [self.mk(ago(age)) for age in (130, 120, 110, 100, 95)]    # ids rise as the files get younger
        newest_first = [self.mk(ago(age)) for age in (140, 150, 160)]            # ids rise as the files get older
        self.run_daily()
        self.assertEqual(self.held(newest_last + newest_first), set(newest_last[2:]))

    def test_a_retention_of_0_keeps_every_file(self):
        ids = [self.mk(ago(age)) for age in (100, 200, 300, 400, 500)]
        self.settings(days=0)
        self.assertIsNone(self.run_daily())
        self.assertEqual(self.held(ids), set(ids))

    def test_a_floor_of_0_is_age_only(self):
        ids = [self.mk(ago(age)) for age in (80, 100, 101, 102, 103)]
        self.settings(keep=0)
        stats = self.run_daily()
        self.assertEqual((stats['pruned'], stats['keep']), (4, 0))
        self.assertEqual(self.held(ids), {ids[0]})

    def test_a_larger_floor_holds_more_back_and_a_smaller_one_lets_more_go(self):
        ids = [self.mk(ago(age)) for age in (100, 101, 102, 103, 104, 105)]
        self.settings(keep=5)
        self.assertEqual(self.run_daily()['pruned'], 1)
        self.assertEqual(self.held(ids), set(ids[:5]))
        self.settings(keep=1)
        later = dt.datetime(2026, 11, 2, 1, 20, tzinfo=UTC)
        from models import db
        from services import scan_report_retention
        with self.app.app_context():
            scan_report_retention.run_daily(db.session, now=later)
        self.assertEqual(self.held(ids), {ids[0]})

    def test_scopes_do_not_mix(self):
        """E1 has five old files, E1b one, E2 four: each environment keeps its own latest 3."""
        e1 = [self.mk(ago(100 + i), environment='e1') for i in range(5)]
        e1b = [self.mk(ago(500), environment='e1b')]
        e2 = [self.mk(ago(400 + i), environment='e2') for i in range(4)]
        self.run_daily()
        self.assertEqual(self.held(e1), set(e1[:3]))
        self.assertEqual(self.held(e1b), set(e1b), 'E1 reports are not E1b reports, however many there are')
        self.assertEqual(self.held(e2), set(e2[:3]))

    def test_one_environment_is_not_protected_by_a_newer_report_of_another(self):
        """Environment A's three recent reports do not protect B's old one."""
        self.mk(ago(1), environment='e1')
        self.mk(ago(2), environment='e1')
        self.mk(ago(3), environment='e1')
        old_b = self.mk(ago(200), environment='e1b')
        old_b2 = self.mk(ago(201), environment='e1b')
        old_b3 = self.mk(ago(202), environment='e1b')
        old_b4 = self.mk(ago(203), environment='e1b')
        self.run_daily()
        self.assertEqual(self.held([old_b, old_b2, old_b3, old_b4]), {old_b, old_b2, old_b3})

    def test_scanner_stream_and_file_format_are_separate_scopes(self):
        """Three old PDFs and three old Word files of one environment, and three old PDFs of another scanner stream:
        nothing goes, each group is within its floor; a fourth PDF of the first stream goes."""
        pdfs = [self.mk(ago(100 + i)) for i in range(3)]
        docx = [self.mk(ago(100 + i), fmt='docx') for i in range(3)]
        other_stream = [self.mk(ago(100 + i), tool='tool2') for i in range(3)]
        no_stream = [self.mk(ago(100 + i), tool=None) for i in range(3)]
        self.assertEqual(self.run_daily()['pruned'], 0)
        extra = self.mk(ago(300))
        self.assertEqual(self.prune(days=90, keep=3)['pruned'], 1)
        self.assertEqual(self.held([extra]), set())
        self.assertEqual(self.held(pdfs + docx + other_stream + no_stream), set(pdfs + docx + other_stream + no_stream))

    def test_comparisons_are_one_scope_per_environment_and_apart_from_environment_reports(self):
        reports = [self.mk(ago(100 + i), kind='environment') for i in range(3)]
        deltas = [self.mk(ago(100 + i), kind='delta') for i in range(4)]
        deltas_b = [self.mk(ago(100 + i), kind='delta', environment='e1b') for i in range(3)]
        self.run_daily()
        self.assertEqual(self.held(reports), set(reports))
        self.assertEqual(self.held(deltas), set(deltas[:3]))
        self.assertEqual(self.held(deltas_b), set(deltas_b))

    def test_project_and_portfolio_reports_are_a_scope_each(self):
        p1 = [self.mk(ago(100 + i), kind='project', environment=None, tool=None, project='p1') for i in range(4)]
        p2 = [self.mk(ago(100 + i), kind='project', environment=None, tool=None, project='p2') for i in range(3)]
        o1 = [self.mk(ago(100 + i), kind='portfolio', environment=None, tool=None, portfolio='1') for i in range(4)]
        o2 = [self.mk(ago(100 + i), kind='portfolio', environment=None, tool=None, portfolio='2') for i in range(2)]
        self.run_daily()
        self.assertEqual(self.held(p1), set(p1[:3]))
        self.assertEqual(self.held(p2), set(p2))
        self.assertEqual(self.held(o1), set(o1[:3]))
        self.assertEqual(self.held(o2), set(o2))

    def test_scheduled_reports_are_counted_per_schedule(self):
        """Two schedules of the same environment: each keeps its own latest 3, and the environment's manual reports
        are a third scope that the schedules' files do not use up."""
        first, second = self.schedule(), self.schedule(cadence='monthly')
        a = [self.mk(ago(100 + i), schedule_id=first) for i in range(5)]
        b = [self.mk(ago(100 + i), schedule_id=second) for i in range(3)]
        manual = [self.mk(ago(100 + i)) for i in range(3)]
        self.run_daily()
        self.assertEqual(self.held(a), set(a[:3]))
        self.assertEqual(self.held(b), set(b))
        self.assertEqual(self.held(manual), set(manual))

    def test_a_deleted_schedules_reports_fall_back_to_their_environment(self):
        orphans = [self.mk(ago(100 + i)) for i in range(4)]        # schedule_id NULL after the schedule went
        self.run_daily()
        self.assertEqual(self.held(orphans), set(orphans[:3]))

    def test_evidence_packs_are_counted_per_frozen_project_and_environment_set(self):
        """The same set in a different order, and with a different period, is one scope; another set is another."""
        a = [self.pack(ago(100), [1, 2, 10], [4, 5]), self.pack(ago(101), [10, 2, 1], [5, 4]),
             self.pack(ago(102), [1, 2, 10], [4, 5]), self.pack(ago(103), [2, 1, 10], [4, 5]),
             self.pack(ago(104), [1, 2, 10], [4, 5])]
        b = [self.pack(ago(100 + i), [1, 2], [4, 5]) for i in range(3)]          # a subset of A's projects
        c = [self.pack(ago(100 + i), [7], [8]) for i in range(2)]
        self.run_daily()
        self.assertEqual(self.held(a), set(a[:3]))
        self.assertEqual(self.held(b), set(b))
        self.assertEqual(self.held(c), set(c))

    def test_an_evidence_pack_with_an_unreadable_scope_is_a_scope_of_its_own(self):
        from models import db
        from models.native import NativeScanReport
        broken = [self.mk(ago(100 + i), kind='evidence_pack', environment=None, tool=None, fmt='zip',
                          scope_json={'project_ids': 'not a list'}) for i in range(4)]
        empty = self.mk(ago(105), kind='evidence_pack', environment=None, tool=None, fmt='zip')
        with self.app.app_context():
            db.session.query(NativeScanReport).filter_by(id=empty).update({'scope_json': None})
            db.session.commit()
        stats = self.run_daily()
        self.assertEqual(stats['pruned'], 0)
        self.assertEqual(self.held(broken + [empty]), set(broken + [empty]))

    def test_a_pack_is_not_an_environment_report(self):
        reports = [self.mk(ago(100 + i)) for i in range(3)]
        packs = [self.pack(ago(100 + i), [1], [2]) for i in range(3)]
        self.run_daily()
        self.assertEqual(self.held(reports + packs), set(reports + packs))

    def test_a_row_whose_file_is_already_gone_keeps_its_record_and_does_not_count(self):
        """Five old reports, the two oldest already pruned: the three that still hold a file are the latest 3 of the
        scope, so none of them goes; the pruned rows are not touched again."""
        from models import db
        from models.native import NativeScanReport
        held = [self.mk(ago(100 + i)) for i in range(3)]
        gone = [self.mk(ago(200 + i), pruned=True) for i in range(2)]
        before = {}
        with self.app.app_context():
            for row in db.session.query(NativeScanReport).filter(NativeScanReport.id.in_(gone)):
                before[row.id] = (row.pruned_at, row.pdf_sha256, row.report_no)
        self.assertEqual(self.run_daily()['pruned'], 0)
        self.assertEqual(self.held(held), set(held))
        with self.app.app_context():
            for row in db.session.query(NativeScanReport).filter(NativeScanReport.id.in_(gone)):
                self.assertEqual((row.pruned_at, row.pdf_sha256, row.report_no), before[row.id])

    def test_not_ready_rows_are_neither_ranked_nor_removed(self):
        from models import db
        from models.native import NativeScanReport
        ids = [self.mk(ago(100 + i)) for i in range(4)]
        failed = self.mk(ago(1))
        with self.app.app_context():
            db.session.query(NativeScanReport).filter_by(id=failed).update({'status': 'failed', 'pdf_data': None})
            db.session.commit()
        self.run_daily()
        self.assertEqual(self.held(ids), set(ids[:3]), 'a failed report is not one of the latest files')

    def test_the_audit_row_and_the_job_record_are_as_before_and_name_the_floor(self):
        from models import db
        from models.dashboard import AuditLog, ScheduledJobRun
        for i in range(5):
            self.mk(ago(100 + i))
        self.run_daily()
        with self.app.app_context():
            (audit,) = db.session.query(AuditLog).filter(AuditLog.action == 'scan_report_files_pruned').all()
            self.assertEqual((audit.actor_type, audit.user_name, audit.target_type),
                             ('system', 'scan_report_retention', 'scan_report'))
            self.assertIn('2 report files removed', audit.detail)
            self.assertIn('90 days', audit.detail)
            self.assertIn('the latest 3 of each report are kept', audit.detail)
            runs = [(r.status, r.items_processed) for r in
                    db.session.query(ScheduledJobRun).filter_by(job_name='scan_report_retention')]
            self.assertEqual(runs, [('success', 2)])

    def test_batches_with_a_floor_commit_each_with_their_audit_row(self):
        ids = [self.mk(ago(100 + i)) for i in range(8)]
        stats = self.prune(days=30, keep=3, batch=2)
        self.assertEqual((stats['pruned'], stats['batches'], stats['remaining']), (5, 3, 0))
        self.assertEqual(self.held(ids), set(ids[:3]))

    def test_a_failed_statement_aborts_the_job_loudly_and_removes_nothing(self):
        ids = [self.mk(ago(100 + i)) for i in range(5)]
        from services import scan_report_retention as retention
        with patch.object(retention, '_prune_statement', side_effect=RuntimeError('boom')):
            with self.assertRaises(RuntimeError):
                self.prune(days=30, keep=3)
        self.assertEqual(self.held(ids), set(ids))
        # and the session is usable afterwards
        self.assertEqual(self.prune(days=30, keep=3)['pruned'], 2)

    def test_prune_refuses_a_floor_out_of_range(self):
        for keep in (-1, 51, None, '3'):
            with self.subTest(keep=keep), self.assertRaises(ValueError):
                self.prune(days=30, keep=keep)


class QueryCountTestCase(_KeepBase):

    def count_statements(self, work):
        """The statements of the calling thread while `work` runs (`tests/sql_counter.py`), as their first words."""
        from models import db
        from tests import sql_counter
        with self.app.app_context():
            engine = db.engine
        with sql_counter.statements(engine) as seen:
            work()
        return [' '.join(text.split()[:2]).upper() for text in seen]

    def scopes(self, count, first_project):
        """`count` evidence pack scopes (each a distinct frozen project set, no foreign keys involved) of four old
        packs: three are within the floor, one goes."""
        ids = []
        for scope in range(count):
            ids.extend(self.pack(ago(100 + i), [first_project + scope], [1]) for i in range(4))
        return ids

    def test_the_number_of_statements_does_not_grow_with_the_number_of_scopes(self):
        three = self.scopes(3, 1000)
        small = self.count_statements(lambda: self.assertEqual(self.prune(days=30, keep=3)['pruned'], 3))
        thirty = self.scopes(30, 2000)
        large = self.count_statements(lambda: self.assertEqual(self.prune(days=30, keep=3)['pruned'], 30))
        print(f'\nreport retention statements: 3 scopes (12 files, 3 removed) = {len(small)}; '
              f'30 scopes (120 files, 30 removed) = {len(large)}; {sorted(set(large))}')
        self.assertEqual(len(small), len(large))
        self.assertEqual(len(self.held(three)), 9)
        self.assertEqual(len(self.held(thirty)), 90)


if __name__ == '__main__':
    unittest.main()
