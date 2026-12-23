"""RPT-06 part 1: migration 217 (`n_scan_report.kind`, `baseline_report_id`, `baseline_test_import_id`,
`snapshot_data`, `snapshot_schema`) on PostgreSQL, and the snapshot helpers of `scan_report_service`.

Schema only, additive, safe to run again (also half-applied); an existing row becomes `kind='environment'`; the two
baseline foreign keys are ON DELETE SET NULL and indexed; the snapshot bytes round-trip, stay out of a plain read, and
`canonical_snapshot` / `snapshot_hash` / `load_snapshot` agree. Runs against the disposable test database `pg_support`
points at.
"""
import gzip
import hashlib
import json
import os
import sys
import unittest
from datetime import date, datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text  # noqa: E402

from tests import pg_support  # noqa: E402

MIGRATION = '217_scan_report_kind_baseline_snapshot'
TABLE = 'n_scan_report'
COLUMNS = ('kind', 'baseline_report_id', 'baseline_test_import_id', 'snapshot_data', 'snapshot_schema')
INDEXES = ('ix_n_scan_report_baseline_report_id', 'ix_n_scan_report_baseline_test_import_id')


class Migration217TestCase(unittest.TestCase):

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        from services.migration_service import run_migrations
        run_migrations(self.app)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- catalog readers ---------------------------------------------------

    def _columns(self):
        with self.db.engine.connect() as conn:
            return {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:t) "
                "AND attnum > 0 AND NOT attisdropped"), {'t': TABLE}).all()}

    def _indexes(self):
        with self.db.engine.connect() as conn:
            return pg_support.index_definitions(conn, TABLE)

    def _history(self):
        from models import Migration
        return {m.name for m in self.db.session.query(Migration).all()}

    def _undo(self):
        """The table as it was before 217 (215's shape): the five columns go, their indexes and keys with them."""
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            for column in COLUMNS:
                conn.execute(text(f'ALTER TABLE {TABLE} DROP COLUMN IF EXISTS {column}'))
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})

    def _forget(self):
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})

    # -- the migration -----------------------------------------------------

    def test_the_migration_is_registered_after_215_and_applied_at_boot(self):
        from services.migration_service import _migration_list
        names = [name for name, _fn in _migration_list()]
        self.assertEqual(names.count(MIGRATION), 1)
        self.assertGreater(names.index(MIGRATION), names.index('215_scan_report_metadata_and_table'))
        self.assertIn(MIGRATION, self._history())
        self.assertTrue(set(COLUMNS) <= self._columns())
        self.assertTrue(set(INDEXES) <= set(self._indexes()))

    def test_the_columns_have_the_types_and_defaults_the_plan_names(self):
        with self.db.engine.connect() as conn:
            rows = {row[0]: row[1:] for row in conn.execute(text(
                "SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns "
                "WHERE table_name = :t AND table_schema = current_schema()"), {'t': TABLE}).all()}
        self.assertEqual(rows['kind'][0:2], ('character varying', 'NO'))
        self.assertIn('environment', rows['kind'][2])
        self.assertEqual(rows['baseline_report_id'][0:2], ('integer', 'YES'))
        self.assertEqual(rows['baseline_test_import_id'][0:2], ('integer', 'YES'))
        self.assertEqual(rows['snapshot_data'][0:2], ('bytea', 'YES'))
        self.assertEqual(rows['snapshot_schema'][0:2], ('smallint', 'YES'))

    def test_it_adds_what_is_missing_keeps_old_rows_as_environment_reports_and_runs_again(self):
        from services.migration_service import run_migrations
        from models.native import NativeScanReport
        project, environment = self._environment()
        report = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                  environment_id=environment.id, project_id=project.id)
        self.db.session.add(report)
        self.db.session.commit()
        report_id = report.id
        self.db.session.expunge_all()
        self._undo()
        self.assertFalse(set(COLUMNS) & self._columns())
        run_migrations(self.app)
        self.assertTrue(set(COLUMNS) <= self._columns())
        self.assertTrue(set(INDEXES) <= set(self._indexes()))
        self.assertIn(MIGRATION, self._history())
        with self.db.engine.connect() as conn:
            row = conn.execute(text('SELECT kind, baseline_report_id, baseline_test_import_id, snapshot_schema, '
                                    'snapshot_data IS NULL FROM n_scan_report WHERE id = :id'),
                               {'id': report_id}).one()
        self.assertEqual(tuple(row), ('environment', None, None, None, True))
        # Again, with the history entry removed: nothing is added twice, nothing fails.
        self._forget()
        run_migrations(self.app)
        self.assertTrue(set(COLUMNS) <= self._columns() and set(INDEXES) <= set(self._indexes()))
        self.assertIn(MIGRATION, self._history())

    def test_half_applied_gets_only_the_missing_part(self):
        from services.migration_service import run_migrations
        # Columns are there (a fresh install builds them from the model), one index and one column are not.
        self._forget()
        with self.db.engine.begin() as conn:
            conn.execute(text('DROP INDEX ix_n_scan_report_baseline_test_import_id'))
            conn.execute(text('ALTER TABLE n_scan_report DROP COLUMN snapshot_schema'))
        run_migrations(self.app)
        self.assertTrue(set(COLUMNS) <= self._columns())
        self.assertTrue(set(INDEXES) <= set(self._indexes()))
        self.assertIn(MIGRATION, self._history())

    def test_the_baseline_columns_are_indexed_for_the_foreign_key_lookup(self):
        indexes = self._indexes()
        self.assertIn('(baseline_report_id)', indexes['ix_n_scan_report_baseline_report_id'])
        self.assertIn('(baseline_test_import_id)', indexes['ix_n_scan_report_baseline_test_import_id'])

    # -- the model ---------------------------------------------------------

    def _environment(self):
        from models.native import NativeEnvironment, NativeProject
        project = NativeProject(name='rpt06-project')
        self.db.session.add(project)
        self.db.session.flush()
        environment = NativeEnvironment(name='dev', product_id=project.id)
        self.db.session.add(environment)
        self.db.session.flush()
        return project, environment

    def _report(self, project, environment, **values):
        from models.native import NativeScanReport
        report = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                  environment_id=environment.id, project_id=project.id, **values)
        self.db.session.add(report)
        self.db.session.flush()
        return report

    def test_a_new_report_is_an_environment_report_without_a_snapshot(self):
        from models.native import NativeScanReport
        project, environment = self._environment()
        report = self._report(project, environment)
        self.db.session.commit()
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReport, report.id)
        self.assertEqual(stored.kind, 'environment')
        # RPT-08 adds `project` and `portfolio` to the same tuple; RPT-06 needs its two.
        self.assertTrue({'environment', 'delta'} <= set(NativeScanReport.KINDS))
        self.assertIsNone(stored.baseline_report_id)
        self.assertIsNone(stored.baseline_test_import_id)
        self.assertIsNone(stored.snapshot_schema)
        self.assertIsNone(stored.snapshot_data)

    def test_the_snapshot_bytes_round_trip_and_stay_out_of_a_plain_read(self):
        from sqlalchemy.orm import undefer
        from models.native import NativeScanReport
        project, environment = self._environment()
        payload = gzip.compress(b'{"schema":3}' * 500, mtime=0)
        report = self._report(project, environment, snapshot_data=payload, snapshot_schema=3, kind='delta')
        self.db.session.commit()
        report_id = report.id
        self.db.session.expire_all()
        plain = self.db.session.get(NativeScanReport, report_id)
        self.assertNotIn('snapshot_data', plain.__dict__)         # deferred: a list read does not pull the bytes
        self.assertEqual((plain.snapshot_schema, plain.kind), (3, 'delta'))
        self.db.session.expire_all()
        loaded = self.db.session.query(NativeScanReport).options(undefer(NativeScanReport.snapshot_data)).one()
        self.assertEqual(bytes(loaded.snapshot_data), payload)

    def test_deleting_the_baseline_report_or_import_keeps_the_comparison(self):
        from models.native import NativeScanReport, NativeScanTool, NativeTest, NativeTestImport
        project, environment = self._environment()
        tool = NativeScanTool(name='rpt06-tool')
        self.db.session.add(tool)
        self.db.session.flush()
        test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, title='t')
        self.db.session.add(test)
        self.db.session.flush()
        baseline_import = NativeTestImport(test_id=test.id)
        self.db.session.add(baseline_import)
        baseline = self._report(project, environment)
        self.db.session.flush()
        delta = self._report(project, environment, kind='delta', baseline_report_id=baseline.id,
                             baseline_test_import_id=baseline_import.id)
        self.db.session.commit()
        delta_id, baseline_id, import_id = delta.id, baseline.id, baseline_import.id
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM n_scan_report WHERE id = :id'), {'id': baseline_id})
            conn.execute(text('DELETE FROM n_test_import WHERE id = :id'), {'id': import_id})
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReport, delta_id)
        self.assertIsNotNone(stored)
        self.assertEqual(stored.kind, 'delta')
        self.assertIsNone(stored.baseline_report_id)
        self.assertIsNone(stored.baseline_test_import_id)

    # -- the snapshot helpers ----------------------------------------------

    @staticmethod
    def _data():
        return {
            'schema': 3, 'kind': 'environment',
            'document': {'report_no': 'SR-2026-000001', 'generated_at': '2026-10-08T10:00:00'},
            'scope': {'environment': 'dev', 'since': date(2026, 10, 1)},
            'counts': {'High': {'open': 2}},
            'findings': [{'id': 9, 'title': 'Zeta ğüşıöç', 'seen': datetime(2026, 10, 2, 3, 4, 5)},
                         {'id': 2, 'title': 'Alpha'}],
        }

    def test_snapshot_hash_is_what_it_was_before_canonical_snapshot_existed(self):
        """The hash must not move: this is the pre-RPT-06 body of `snapshot_hash`, copied."""
        from services import scan_report_service as svc

        def old_snapshot_hash(data):
            body = {k: v for k, v in data.items() if k != 'document'}
            body['findings'] = sorted(body.get('findings') or [], key=lambda row: row['id'])
            canonical = json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
                                   default=svc._json_default)
            return hashlib.sha256(canonical.encode('utf-8')).hexdigest()

        data = self._data()
        self.assertEqual(svc.snapshot_hash(data), old_snapshot_hash(data))
        self.assertEqual(svc.snapshot_hash({'schema': 3}), old_snapshot_hash({'schema': 3}))
        shuffled = dict(data, findings=list(reversed(data['findings'])))
        self.assertEqual(svc.snapshot_hash(shuffled), svc.snapshot_hash(data))
        self.assertEqual(svc.snapshot_hash(dict(data, document={'report_no': 'other'})), svc.snapshot_hash(data))

    def test_canonical_snapshot_with_the_document_hashes_back_to_the_same_value(self):
        from services import scan_report_service as svc
        data = self._data()
        plain = svc.canonical_snapshot(data)
        self.assertNotIn(b'"document"', plain)
        self.assertEqual(hashlib.sha256(plain).hexdigest(), svc.snapshot_hash(data))
        full = svc.canonical_snapshot(data, with_document=True)
        self.assertIn(b'SR-2026-000001', full)
        stored = json.loads(full)
        self.assertEqual([f['id'] for f in stored['findings']], [2, 9])
        stored.pop('document')
        # The stored copy (dates are text now) hashes to the value the row keeps.
        self.assertEqual(svc.snapshot_hash(stored), svc.snapshot_hash(data))

    def test_load_snapshot_reads_the_stored_bytes_or_says_none(self):
        from models.native import NativeScanReport
        from services import scan_report_service as svc
        data = self._data()
        report = NativeScanReport(report_no='SR-X', snapshot_data=gzip.compress(
            svc.canonical_snapshot(data, with_document=True), mtime=0), snapshot_schema=3)
        loaded = svc.load_snapshot(report)
        self.assertEqual(loaded['document']['report_no'], 'SR-2026-000001')
        self.assertEqual(loaded['findings'][0]['title'], 'Alpha')
        self.assertEqual(loaded['findings'][1]['title'], 'Zeta ğüşıöç')
        body = {k: v for k, v in loaded.items() if k != 'document'}
        self.assertEqual(svc.snapshot_hash(body), svc.snapshot_hash(data))
        self.assertIsNone(svc.load_snapshot(NativeScanReport(report_no='SR-Y')))
        self.assertIsNone(svc.load_snapshot(NativeScanReport(report_no='SR-Z', snapshot_data=b'not gzip')))
        self.assertIsNone(svc.load_snapshot(NativeScanReport(report_no='SR-W',
                                                             snapshot_data=gzip.compress(b'[1, 2]'))))


if __name__ == '__main__':
    unittest.main()
