"""RPT-04 part 1: migration 216 (`n_scan_report_schedule`, and `schedule_id`, `origin`, `recipients` on
`n_scan_report`) on PostgreSQL.

Schema only, additive, safe to run again (also half-applied), and the models behave: the table's defaults, the
unique index that allows one weekly and one monthly schedule per environment and scanner stream, the partial index the
dispatch reads, the foreign keys that must not block deleting a report, a schedule or a user, and the default an older
pod's INSERT into `n_scan_report` gets. Runs against the disposable test database `pg_support` points at.
"""
import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text  # noqa: E402
from sqlalchemy.exc import IntegrityError  # noqa: E402

from tests import pg_support  # noqa: E402

MIGRATION = '216_scan_report_schedule'
SCHEDULE = 'n_scan_report_schedule'
REPORT = 'n_scan_report'
NEW_COLUMNS = ('schedule_id', 'origin', 'recipients')


class Migration216TestCase(unittest.TestCase):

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
                "AND attnum > 0 AND NOT attisdropped"), {'t': REPORT}).all()}

    def _exists(self, name):
        with self.db.engine.connect() as conn:
            return conn.execute(text('SELECT to_regclass(:name)'), {'name': name}).scalar() is not None

    def _constraints(self):
        with self.db.engine.connect() as conn:
            return {row[0] for row in conn.execute(text(
                "SELECT conname FROM pg_constraint WHERE conname IN "
                "('fk_n_scan_report_schedule_id', 'fk_n_scan_report_schedule_last_report')")).all()}

    def _history(self):
        from models import Migration
        return {m.name for m in self.db.session.query(Migration).all()}

    def _complete(self):
        return (set(NEW_COLUMNS) <= self._columns() and self._exists(SCHEDULE)
                and self._exists('ix_n_scan_report_schedule_id') and len(self._constraints()) == 2)

    def _undo(self):
        """The schema as it was before 216."""
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            conn.execute(text(f'DROP TABLE IF EXISTS {SCHEDULE} CASCADE'))
            conn.execute(text(f'ALTER TABLE {REPORT} DROP COLUMN IF EXISTS schedule_id, '
                              'DROP COLUMN IF EXISTS origin, DROP COLUMN IF EXISTS recipients'))
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})

    # -- the migration -----------------------------------------------------

    def test_the_migration_follows_215_and_is_applied_at_boot(self):
        from services.migration_service import _migration_list
        names = [name for name, _fn in _migration_list()]
        self.assertIn(MIGRATION, names)
        self.assertEqual(names[names.index(MIGRATION) - 1], '215_scan_report_metadata_and_table')
        self.assertIn(MIGRATION, self._history())
        self.assertTrue(self._complete())

    def test_it_adds_what_is_missing_and_runs_again_without_change(self):
        from services.migration_service import run_migrations
        self._undo()
        self.assertFalse(set(NEW_COLUMNS) & self._columns())
        self.assertFalse(self._exists(SCHEDULE))
        run_migrations(self.app)
        self.assertTrue(self._complete())
        self.assertIn(MIGRATION, self._history())
        # Again, with the history entry removed: nothing is added twice, nothing fails.
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})
        run_migrations(self.app)
        self.assertTrue(self._complete())
        self.assertIn(MIGRATION, self._history())

    def test_the_function_itself_can_be_called_twice(self):
        from services.migration_service import _migrate_216_scan_report_schedule
        _migrate_216_scan_report_schedule(self.app)
        _migrate_216_scan_report_schedule(self.app)
        self.assertTrue(self._complete())

    def test_half_applied_gets_only_the_missing_part(self):
        from services.migration_service import run_migrations
        # Only the columns are there.
        self._undo()
        with self.db.engine.begin() as conn:
            conn.execute(text(f"ALTER TABLE {REPORT} ADD COLUMN schedule_id INTEGER, "
                              "ADD COLUMN origin VARCHAR(12) NOT NULL DEFAULT 'manual', ADD COLUMN recipients JSON"))
        run_migrations(self.app)
        self.assertTrue(self._complete())
        # Only some columns, no table.
        self._undo()
        with self.db.engine.begin() as conn:
            conn.execute(text(f'ALTER TABLE {REPORT} ADD COLUMN recipients JSON'))
        run_migrations(self.app)
        self.assertTrue(self._complete())
        # The table is there (a model-created one has no foreign keys of the pair yet), the columns are not.
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            conn.execute(text(f'ALTER TABLE {REPORT} DROP COLUMN schedule_id, DROP COLUMN origin, '
                              'DROP COLUMN recipients'))
            conn.execute(text(f'ALTER TABLE {SCHEDULE} DROP CONSTRAINT IF EXISTS fk_n_scan_report_schedule_last_report'))
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})
        run_migrations(self.app)
        self.assertTrue(self._complete())

    def test_an_older_pods_insert_takes_the_manual_default(self):
        """RollingUpdate: a pod of the release before this one inserts a report without the new columns."""
        from models.native import NativeScanReport
        project, environment, _tool = self._environment()
        self.db.session.commit()
        with self.db.engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO n_scan_report (report_no, revision, environment_id, project_id, language, status, "
                "attempts, notify_attempts, requested_at) VALUES ('SR-OLD-1', 1, :e, :p, 'en', 'queued', 0, 0, now())"),
                {'e': environment.id, 'p': project.id})
        stored = self.db.session.query(NativeScanReport).filter_by(report_no='SR-OLD-1').one()
        self.assertEqual(stored.origin, 'manual')
        self.assertIsNone(stored.schedule_id)
        self.assertIsNone(stored.recipients)

    # -- the model ---------------------------------------------------------

    def _environment(self, name='dev'):
        from models.native import NativeEnvironment, NativeProject, NativeScanTool
        project = self.db.session.query(NativeProject).filter_by(name='rpt04-project').first()
        if project is None:
            project = NativeProject(name='rpt04-project')
            self.db.session.add(project)
            self.db.session.flush()
        environment = NativeEnvironment(name=name, product_id=project.id)
        tool = NativeScanTool(name=f'rpt04-tool-{name}')
        self.db.session.add_all([environment, tool])
        self.db.session.flush()
        return project, environment, tool

    def _user(self, user_id='rpt04-user'):
        from models import User
        user = User(id=user_id, name='Owner', email=f'{user_id}@example.invalid')
        self.db.session.add(user)
        self.db.session.flush()
        return user

    def _schedule(self, project, environment, **overrides):
        from models.native import NativeScanReportSchedule
        values = dict(environment_id=environment.id, project_id=project.id, cadence='weekly', weekday=0,
                      options={'run': 'latest'})
        values.update(overrides)
        row = NativeScanReportSchedule(**values)
        self.db.session.add(row)
        self.db.session.flush()
        return row

    def test_a_schedule_takes_its_defaults(self):
        from models.native import NativeScanReportSchedule
        project, environment, _tool = self._environment()
        row = self._schedule(project, environment)
        self.db.session.commit()
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReportSchedule, row.id)
        self.assertTrue(stored.enabled)
        self.assertIsNotNone(stored.created_at)
        for column in ('scan_tool_id', 'day_of_month', 'next_run_at', 'last_run_at', 'last_report_id', 'last_error',
                       'last_error_i18n', 'created_by_id', 'updated_at', 'updated_by_id'):
            self.assertIsNone(getattr(stored, column), column)
        self.assertEqual(stored.options, {'run': 'latest'})
        self.assertEqual(stored.environment.id, environment.id)
        self.assertEqual(stored.project.id, project.id)

    def test_a_report_row_defaults_to_manual_and_carries_the_schedule_and_recipients(self):
        from models.native import NativeScanReport
        project, environment, _tool = self._environment()
        schedule = self._schedule(project, environment)
        manual = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                  environment_id=environment.id, project_id=project.id)
        scheduled = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                     environment_id=environment.id, project_id=project.id, origin='scheduled',
                                     schedule_id=schedule.id, recipients=['a@example.invalid', 'b@example.invalid'])
        self.db.session.add_all([manual, scheduled])
        self.db.session.commit()
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeScanReport, manual.id).origin, 'manual')
        self.assertIsNone(self.db.session.get(NativeScanReport, manual.id).schedule_id)
        stored = self.db.session.get(NativeScanReport, scheduled.id)
        self.assertEqual((stored.origin, stored.schedule_id), ('scheduled', schedule.id))
        self.assertEqual(stored.recipients, ['a@example.invalid', 'b@example.invalid'])

    def test_the_new_status_is_part_of_the_model(self):
        from models.native import NativeScanReport
        self.assertEqual(NativeScanReport.STATUS_UNCHANGED, 'unchanged')
        self.assertIn('unchanged', NativeScanReport.STATUSES)
        self.assertNotIn('unchanged', NativeScanReport.UNFINISHED_STATUSES)
        project, environment, _tool = self._environment()
        row = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                               environment_id=environment.id, project_id=project.id, status='unchanged')
        self.db.session.add(row)
        self.db.session.commit()
        self.assertEqual(self.db.session.get(NativeScanReport, row.id).status, 'unchanged')

    def test_one_weekly_and_one_monthly_schedule_per_environment_and_stream(self):
        project, environment, tool = self._environment()
        self._schedule(project, environment)                                              # all scanners, weekly
        self._schedule(project, environment, cadence='monthly', weekday=None, day_of_month=1)
        self._schedule(project, environment, scan_tool_id=tool.id)                        # one scanner, weekly
        self.db.session.commit()
        # The same environment, stream and cadence again: refused, for the "all scanners" stream too (NULL).
        for extra in ({}, {'scan_tool_id': tool.id}):
            with self.subTest(stream=extra):
                self.db.session.add(self._schedule_row(project, environment, **extra))
                with self.assertRaises(IntegrityError):
                    self.db.session.commit()
                self.db.session.rollback()
        # Another environment is its own stream.
        _p, other, _t = self._environment('prod')
        self._schedule(project, other)
        self.db.session.commit()

    def _schedule_row(self, project, environment, **overrides):
        from models.native import NativeScanReportSchedule
        values = dict(environment_id=environment.id, project_id=project.id, cadence='weekly', weekday=2,
                      options={'run': 'latest'})
        values.update(overrides)
        return NativeScanReportSchedule(**values)

    def test_the_indexes_the_dispatch_and_the_delete_read_exist(self):
        with self.db.engine.connect() as conn:
            definitions = pg_support.index_definitions(conn, SCHEDULE)
            report_indexes = pg_support.index_names(conn, REPORT)
        unique = definitions['uq_n_scan_report_schedule_stream']
        self.assertIn('UNIQUE', unique)
        self.assertIn('COALESCE(scan_tool_id, 0)', unique)
        self.assertTrue(unique.split('(', 1)[1].startswith('environment_id'))
        due = definitions['ix_n_scan_report_schedule_due']
        self.assertIn('next_run_at', due)
        self.assertIn('WHERE enabled', due)
        for name in ('ix_n_scan_report_schedule_project_id', 'ix_n_scan_report_schedule_scan_tool_id',
                     'ix_n_scan_report_schedule_last_report_id', 'ix_n_scan_report_schedule_created_by_id',
                     'ix_n_scan_report_schedule_updated_by_id'):
            self.assertIn(name, definitions)
        self.assertIn('ix_n_scan_report_schedule_id', report_indexes)

    def test_deleting_a_schedule_a_report_or_a_user_keeps_the_others(self):
        from models.native import NativeScanReport, NativeScanReportSchedule
        project, environment, tool = self._environment()
        creator = self._user('rpt04-creator')
        schedule = self._schedule(project, environment, scan_tool_id=tool.id, created_by_id=creator.id,
                                  updated_by_id=creator.id)
        report = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                  environment_id=environment.id, project_id=project.id, origin='scheduled',
                                  schedule_id=schedule.id, status='ready')
        self.db.session.add(report)
        self.db.session.flush()
        schedule.last_report_id = report.id
        self.db.session.commit()
        schedule_id, report_id = schedule.id, report.id

        # The creator goes: the schedule stays, anonymous.
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM dashboard_user WHERE id = :id'), {'id': creator.id})
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReportSchedule, schedule_id)
        self.assertIsNotNone(stored)
        self.assertIsNone(stored.created_by_id)
        self.assertIsNone(stored.updated_by_id)

        # The report goes: the schedule stays and forgets it.
        with self.db.engine.begin() as conn:
            conn.execute(text('UPDATE n_scan_report SET status = :s WHERE id = :id'), {'s': 'failed', 'id': report_id})
            conn.execute(text('DELETE FROM n_scan_report WHERE id = :id'), {'id': report_id})
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(NativeScanReportSchedule, schedule_id).last_report_id)

        # The scanner goes: the schedule becomes "all scanners" in the column (the page would say so).
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM n_scan_tool WHERE id = :id'), {'id': tool.id})
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(NativeScanReportSchedule, schedule_id).scan_tool_id)

    def test_deleting_the_schedule_keeps_its_report_and_where_it_came_from(self):
        from models.native import NativeScanReport
        project, environment, _tool = self._environment()
        schedule = self._schedule(project, environment)
        report = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                  environment_id=environment.id, project_id=project.id, origin='scheduled',
                                  schedule_id=schedule.id, status='ready')
        self.db.session.add(report)
        self.db.session.flush()
        schedule.last_report_id = report.id
        self.db.session.commit()
        report_id = report.id
        self.db.session.delete(schedule)
        self.db.session.commit()
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReport, report_id)
        self.assertIsNotNone(stored)
        self.assertIsNone(stored.schedule_id)
        self.assertEqual(stored.origin, 'scheduled')

    def test_the_dispatch_can_claim_a_due_slot_by_one_conditional_update(self):
        """The shape part 2 uses; the columns and types it needs are there and a second claim changes nothing."""
        from models.native import NativeScanReportSchedule
        project, environment, _tool = self._environment()
        slot = datetime(2026, 10, 12, 4, 45)
        row = self._schedule(project, environment, next_run_at=slot)
        self.db.session.commit()
        claim = text(
            "UPDATE n_scan_report_schedule SET next_run_at = :following, last_run_at = :now "
            "WHERE id = :id AND enabled AND next_run_at = :slot")
        args = {'id': row.id, 'slot': slot, 'following': datetime(2026, 10, 19, 4, 45), 'now': datetime(2026, 10, 12, 4, 46)}
        with self.db.engine.begin() as conn:
            self.assertEqual(conn.execute(claim, args).rowcount, 1)
        with self.db.engine.begin() as conn:
            self.assertEqual(conn.execute(claim, args).rowcount, 0)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeScanReportSchedule, row.id).next_run_at, args['following'])


if __name__ == '__main__':
    unittest.main()
