"""RPT-01 part 1: migration 215 (`n_test_import.scan_metadata`, `n_scan_report`, `n_scan_report_no_seq`) on PostgreSQL.

Schema only, additive, safe to run again (also half-applied), and the model behaves: defaults for the queue columns,
a unique report number from the sequence, the PDF bytes round-trip and stay out of a plain read, the partial index
the sweep reads, and the foreign keys that must not block deleting a requester or an import. Runs against the
disposable test database `pg_support` points at.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text  # noqa: E402

from tests import pg_support  # noqa: E402

MIGRATION = '215_scan_report_metadata_and_table'
TABLE = 'n_scan_report'
SEQUENCE = 'n_scan_report_no_seq'


class Migration215TestCase(unittest.TestCase):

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

    def _has_column(self):
        with self.db.engine.connect() as conn:
            return conn.execute(text(
                "SELECT COUNT(*) FROM pg_attribute WHERE attrelid = to_regclass('n_test_import') "
                "AND attname = 'scan_metadata' AND NOT attisdropped")).scalar() == 1

    def _exists(self, name):
        with self.db.engine.connect() as conn:
            return conn.execute(text('SELECT to_regclass(:name)'), {'name': name}).scalar() is not None

    def _history(self):
        from models import Migration
        return {m.name for m in self.db.session.query(Migration).all()}

    def _undo(self):
        """The schema as it was before 215."""
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            # CASCADE: RPT-04's schedule table (216) holds a foreign key to the report table.
            conn.execute(text(f'DROP TABLE IF EXISTS {TABLE} CASCADE'))
            conn.execute(text(f'DROP SEQUENCE IF EXISTS {SEQUENCE}'))
            conn.execute(text('ALTER TABLE n_test_import DROP COLUMN IF EXISTS scan_metadata'))
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})

    # -- the migration -----------------------------------------------------

    def test_the_migration_is_registered_after_214_and_applied_at_boot(self):
        from services.migration_service import _migration_list
        names = [name for name, _fn in _migration_list()]
        self.assertIn(MIGRATION, names)
        # 216 (RPT-04) follows; nothing sits between them.
        self.assertEqual(names[names.index(MIGRATION) + 1], '216_scan_report_schedule')
        self.assertEqual(names.count(MIGRATION), 1)
        # Later migrations (216 onwards) follow it; it is no longer the last one.
        self.assertLess(names.index(MIGRATION), len(names))
        self.assertEqual(names[names.index(MIGRATION) - 1], '214_parser_definition_v2_and_revisions')
        self.assertIn(MIGRATION, self._history())
        self.assertTrue(self._has_column())
        self.assertTrue(self._exists(TABLE))
        self.assertTrue(self._exists(SEQUENCE))

    def test_it_adds_what_is_missing_and_runs_again_without_change(self):
        from services.migration_service import run_migrations
        self._undo()
        self.assertFalse(self._has_column())
        self.assertFalse(self._exists(TABLE))
        self.assertFalse(self._exists(SEQUENCE))
        run_migrations(self.app)
        self.assertTrue(self._has_column())
        self.assertTrue(self._exists(TABLE))
        self.assertTrue(self._exists(SEQUENCE))
        self.assertIn(MIGRATION, self._history())
        # Again, with the history entry removed: nothing is added twice, nothing fails.
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})
        run_migrations(self.app)
        self.assertTrue(self._has_column() and self._exists(TABLE) and self._exists(SEQUENCE))
        self.assertIn(MIGRATION, self._history())

    def test_half_applied_gets_only_the_missing_half(self):
        from services.migration_service import run_migrations
        # The column is there, the table and sequence are not.
        self._undo()
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_test_import ADD COLUMN scan_metadata JSON'))
        run_migrations(self.app)
        self.assertTrue(self._exists(TABLE) and self._exists(SEQUENCE))
        # The table and sequence are there, the column is not.
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_test_import DROP COLUMN scan_metadata'))
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})
        run_migrations(self.app)
        self.assertTrue(self._has_column())
        # Only the sequence is left over from an interrupted earlier run: the table is still created.
        self._undo()
        with self.db.engine.begin() as conn:
            conn.execute(text(f'CREATE SEQUENCE {SEQUENCE}'))
        run_migrations(self.app)
        self.assertTrue(self._has_column() and self._exists(TABLE))

    # -- the model ---------------------------------------------------------

    def _environment(self):
        from models.native import NativeEnvironment, NativeProject, NativeScanTool
        project = NativeProject(name='rpt01-project')
        self.db.session.add(project)
        self.db.session.flush()
        environment = NativeEnvironment(name='dev', product_id=project.id)
        tool = NativeScanTool(name='rpt01-tool')
        self.db.session.add_all([environment, tool])
        self.db.session.flush()
        return project, environment, tool

    def _user(self, user_id='rpt01-user'):
        from models import User
        user = User(id=user_id, name='Requester', email=f'{user_id}@example.invalid')
        self.db.session.add(user)
        self.db.session.flush()
        return user

    def test_a_queued_report_takes_the_queue_defaults(self):
        from models.native import NativeScanReport
        project, environment, _tool = self._environment()
        user = self._user()
        number = NativeScanReport.next_report_no(self.db.session)
        report = NativeScanReport(report_no=number, environment_id=environment.id, project_id=project.id,
                                  requested_by_id=user.id)
        self.db.session.add(report)
        self.db.session.commit()
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReport, report.id)
        self.assertEqual(stored.status, 'queued')
        self.assertEqual((stored.revision, stored.attempts, stored.notify_attempts), (1, 0, 0))
        self.assertEqual(stored.language, 'en')
        self.assertIsNotNone(stored.requested_at)
        self.assertIsNotNone(stored.created)
        for column in ('lease_owner', 'lease_expires_at', 'claimed_at', 'finished_at', 'notified_at', 'notify_error',
                       'error', 'error_i18n', 'pdf_sha256', 'snapshot_sha256', 'size_bytes', 'counts', 'options',
                       'generated_at', 'scan_tool_id', 'test_import_id'):
            self.assertIsNone(getattr(stored, column), column)
        self.assertEqual(stored.requested_by.id, user.id)
        self.assertEqual(stored.environment.id, environment.id)
        self.assertEqual(stored.project.id, project.id)

    def test_report_numbers_come_from_the_sequence_and_are_unique(self):
        import re
        from sqlalchemy.exc import IntegrityError
        from models.native import NativeScanReport
        project, environment, _tool = self._environment()
        numbers = [NativeScanReport.next_report_no(self.db.session) for _ in range(3)]
        for number in numbers:
            self.assertRegex(number, r'^SR-\d{4}-\d{6}$')
        values = [int(re.search(r'-(\d+)$', n).group(1)) for n in numbers]
        self.assertEqual(values, sorted(set(values)))
        self.assertEqual(values[2] - values[0], 2)
        self.db.session.add(NativeScanReport(report_no=numbers[0], environment_id=environment.id,
                                             project_id=project.id))
        self.db.session.commit()
        self.db.session.add(NativeScanReport(report_no=numbers[0], environment_id=environment.id,
                                             project_id=project.id))
        with self.assertRaises(IntegrityError):
            self.db.session.commit()
        self.db.session.rollback()

    def test_the_pdf_bytes_round_trip_and_stay_out_of_a_plain_read(self):
        from sqlalchemy.orm import undefer
        from models.native import NativeScanReport
        project, environment, _tool = self._environment()
        pdf = b'%PDF-1.4\n' + bytes(range(256)) * 40 + b'\n%%EOF'
        report = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                  environment_id=environment.id, project_id=project.id,
                                  status='ready', pdf_data=pdf, size_bytes=len(pdf))
        self.db.session.add(report)
        self.db.session.commit()
        report_id = report.id
        self.db.session.expire_all()
        plain = self.db.session.get(NativeScanReport, report_id)
        self.assertNotIn('pdf_data', plain.__dict__)          # deferred: a list read does not pull the bytes
        self.assertEqual(plain.size_bytes, len(pdf))
        self.db.session.expire_all()
        loaded = self.db.session.query(NativeScanReport).options(undefer(NativeScanReport.pdf_data)).one()
        self.assertEqual(bytes(loaded.pdf_data), pdf)

    def test_json_columns_round_trip(self):
        from models.native import NativeScanReport
        project, environment, _tool = self._environment()
        options = {'states': ['open', 'risk_accepted'], 'min_severity': 'Low', 'details': True}
        counts = {'Critical': {'open': 2}, 'High': {'open': 1, 'mitigated': 3}}
        report = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                  environment_id=environment.id, project_id=project.id,
                                  options=options, counts=counts,
                                  error_i18n={'key': 'too_many_rows', 'params': {'max': 5000}})
        self.db.session.add(report)
        self.db.session.commit()
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReport, report.id)
        self.assertEqual(stored.options, options)
        self.assertEqual(stored.counts, counts)
        self.assertEqual(stored.error_i18n['params']['max'], 5000)

    def test_the_indexes_the_queue_and_the_list_read_exist(self):
        with self.db.engine.connect() as conn:
            definitions = pg_support.index_definitions(conn, TABLE)
        names = set(definitions)
        self.assertIn('ix_n_scan_report_env_created', names)
        self.assertIn('ix_n_scan_report_unfinished', names)
        self.assertIn('ix_n_scan_report_project_id', names)
        self.assertIn('ix_n_scan_report_requested_by_id', names)
        self.assertIn('created DESC', definitions['ix_n_scan_report_env_created'])
        # The sweep's index holds only the unfinished rows.
        partial = definitions['ix_n_scan_report_unfinished']
        self.assertIn('WHERE', partial)
        self.assertIn('queued', partial)
        self.assertIn('running', partial)
        self.assertNotIn('ready', partial)
        # report_no is unique (its own index).
        self.assertTrue(any('UNIQUE' in d and 'report_no' in d for d in definitions.values()))

    def test_the_sweep_can_claim_a_queued_row_by_one_conditional_update(self):
        """The shape part 3 uses (`UPDATE ... WHERE status = 'queued' OR an expired lease`): the columns and types
        it needs are there, and a second claim of the same row changes nothing."""
        from models.native import NativeScanReport
        project, environment, _tool = self._environment()
        report = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                  environment_id=environment.id, project_id=project.id)
        self.db.session.add(report)
        self.db.session.commit()
        claim = text(
            "UPDATE n_scan_report SET status = 'running', lease_owner = :owner, lease_expires_at = now() + "
            "interval '10 minutes', claimed_at = now(), attempts = attempts + 1 WHERE id = :id AND "
            "(status = 'queued' OR (status = 'running' AND lease_expires_at <= now()))")
        with self.db.engine.begin() as conn:
            self.assertEqual(conn.execute(claim, {'id': report.id, 'owner': 'pod-a:1'}).rowcount, 1)
        with self.db.engine.begin() as conn:
            self.assertEqual(conn.execute(claim, {'id': report.id, 'owner': 'pod-b:2'}).rowcount, 0)
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReport, report.id)
        self.assertEqual((stored.status, stored.lease_owner, stored.attempts), ('running', 'pod-a:1', 1))

    def test_deleting_the_requester_or_the_import_keeps_the_report(self):
        from models import User
        from models.native import NativeScanReport, NativeTest, NativeTestImport
        project, environment, tool = self._environment()
        user = self._user('rpt01-gone')
        test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, title='t')
        self.db.session.add(test)
        self.db.session.flush()
        test_import = NativeTestImport(test_id=test.id, scan_metadata={'tool_version': '1'})
        self.db.session.add(test_import)
        self.db.session.flush()
        report = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                  environment_id=environment.id, project_id=project.id, scan_tool_id=tool.id,
                                  test_import_id=test_import.id, requested_by_id=user.id)
        self.db.session.add(report)
        self.db.session.commit()
        report_id = report.id
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM dashboard_user WHERE id = :id'), {'id': user.id})
            conn.execute(text('DELETE FROM n_test_import WHERE id = :id'), {'id': test_import.id})
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReport, report_id)
        self.assertIsNotNone(stored)
        self.assertIsNone(stored.requested_by_id)
        self.assertIsNone(stored.test_import_id)
        self.assertEqual(stored.scan_tool_id, tool.id)
        self.assertEqual(self.db.session.query(User).filter_by(id='rpt01-gone').count(), 0)

    def test_scan_metadata_round_trips_on_an_import_row(self):
        from models.native import NativeTest, NativeTestImport
        _project, environment, tool = self._environment()
        test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, title='t')
        self.db.session.add(test)
        self.db.session.flush()
        meta = {'tool_version': '26.1.0.0059', 'rulepacks': [{'name': 'Core', 'version': '2026.3'}], 'loc': 0}
        row = NativeTestImport(test_id=test.id, scan_metadata=meta)
        empty = NativeTestImport(test_id=test.id)
        self.db.session.add_all([row, empty])
        self.db.session.commit()
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeTestImport, row.id).scan_metadata, meta)
        self.assertIsNone(self.db.session.get(NativeTestImport, empty.id).scan_metadata)


if __name__ == '__main__':
    unittest.main()
