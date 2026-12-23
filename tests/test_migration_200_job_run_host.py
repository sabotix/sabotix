"""Migration 200 (OPS-03, K11 a): `scheduled_job_run.host`, filled by `job_run`, shown on Job Health.

The column is added only when it is missing (the ALTER's lock is not taken at all once it exists), under a
lock_timeout, and running the migration again changes nothing. `job_run` and the heartbeat loops record the
`<host>:<pid>` of the process that ran the job; the panel shows it under the last run, and a double fire from two
processes names both.
"""
import threading
import unittest
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine, text

from tests import pg_support

NAME = '200_scheduled_job_run_host'


class _AppCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()  # runs the migrations, 200 included
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def has_column(self):
        return self.db.session.execute(text(
            "SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema() "
            "AND table_name = 'scheduled_job_run' AND column_name = 'host'")).scalar() == 1

    def drop_column(self):
        self.db.session.execute(text('ALTER TABLE scheduled_job_run DROP COLUMN IF EXISTS host'))
        self.db.session.commit()


class Migration200Test(_AppCase):

    def tearDown(self):
        # Every test leaves the column in place for the next one.
        self.db.session.rollback()
        if not self.has_column():
            self.db.session.execute(text('ALTER TABLE scheduled_job_run ADD COLUMN host VARCHAR(255)'))
            self.db.session.commit()
        super().tearDown()

    def test_the_column_exists_nullable_and_is_recorded_once_after_196(self):
        from services.migration_service import _migration_list
        names = [name for name, _ in _migration_list()]
        self.assertEqual(names.count(NAME), 1)
        self.assertGreater(names.index(NAME), names.index('196_widen_advisory_ecosystems_default'))
        row = self.db.session.execute(text(
            "SELECT data_type, character_maximum_length, is_nullable FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = 'scheduled_job_run' AND column_name = 'host'"
        )).first()
        self.assertEqual(tuple(row), ('character varying', 255, 'YES'))
        recorded = self.db.session.execute(text("SELECT count(*) FROM migration_history WHERE name = :n"),
                                           {'n': NAME}).scalar()
        self.assertEqual(recorded, 1)

    def test_it_adds_the_column_when_missing_and_a_second_run_changes_nothing(self):
        from services.migration_service import _migrate_200_scheduled_job_run_host
        self.drop_column()
        self.assertFalse(self.has_column())
        self.db.session.remove()
        _migrate_200_scheduled_job_run_host(self.app)
        self.assertTrue(self.has_column())
        _migrate_200_scheduled_job_run_host(self.app)
        self.assertTrue(self.has_column())

    def _hold_table_lock(self):
        """Another connection inside a transaction that read the table: it holds ACCESS SHARE until released."""
        engine = create_engine(pg_support.schema_url())
        self.addCleanup(engine.dispose)
        conn = engine.connect()
        trans = conn.begin()
        conn.execute(text('SELECT count(*) FROM scheduled_job_run'))

        def release():
            trans.rollback()
            conn.close()
        return release

    def test_with_the_column_present_it_takes_no_lock(self):
        """A job writing its run holds the table: the migration must not queue behind it once the column exists."""
        from services.migration_service import _migrate_200_scheduled_job_run_host
        self.db.session.remove()
        release = self._hold_table_lock()
        try:
            done = threading.Event()
            worker = threading.Thread(target=lambda: (_migrate_200_scheduled_job_run_host(self.app), done.set()))
            worker.start()
            worker.join(3)
            self.assertTrue(done.is_set(), 'returned at once, without waiting for the lock')
        finally:
            release()

    def test_a_missing_column_behind_a_held_lock_gives_up_after_the_lock_timeout(self):
        from sqlalchemy.exc import OperationalError
        from services.migration_service import M200_LOCK_TIMEOUT, _migrate_200_scheduled_job_run_host
        self.assertEqual(M200_LOCK_TIMEOUT, '5s')
        self.drop_column()
        self.db.session.remove()
        release = self._hold_table_lock()
        try:
            started = datetime.now(timezone.utc)
            with self.assertRaises(OperationalError) as raised:
                _migrate_200_scheduled_job_run_host(self.app)
            self.assertIn('lock timeout', str(raised.exception))
            self.assertLess((datetime.now(timezone.utc) - started).total_seconds(), 30)
        finally:
            release()
        self.assertFalse(self.has_column())


class JobRunHostTest(_AppCase):

    def setUp(self):
        super().setUp()
        from models import ScheduledJobRun
        self.db.session.query(ScheduledJobRun).delete()
        self.db.session.commit()

    def test_job_run_records_this_process(self):
        from models import ScheduledJobRun
        from services.job_health_service import job_run
        from services.scheduler_runtime import identity
        with job_run('vuln_intel_fetch'):
            pass
        run = ScheduledJobRun.query.filter_by(job_name='vuln_intel_fetch').one()
        self.assertEqual(run.host, identity())
        self.assertRegex(run.host, r'^.+:\d+$')

    def test_a_heartbeat_loop_records_this_process(self):
        from models import ScheduledJobRun
        from services import job_health_service as health
        from services.scheduler_runtime import identity
        name = 'scan_schedule_dispatch'
        self.assertIn(name, health.HEARTBEAT_JOBS)
        with health.job_run(name) as outcome:
            outcome.report(succeeded=1, failed=0, processed=1)
        run = ScheduledJobRun.query.filter_by(job_name=name).one()
        self.assertEqual(run.host, identity())


class PanelHostTest(_AppCase):

    def setUp(self):
        super().setUp()
        from models import ScheduledJobRun, User
        self.db.session.query(ScheduledJobRun).delete()
        if not self.db.session.get(User, 'ops03-host-admin'):
            admin = User(id='ops03-host-admin', name='Admin', email='ops03-host-admin@test.com')
            admin.role = 'admin'
            self.db.session.add(admin)
        self.db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'ops03-host-admin'
            sess['_fresh'] = True

    def add_run(self, started, host):
        from models import ScheduledJobRun
        self.db.session.add(ScheduledJobRun(job_name='vuln_intel_fetch', started_at=started,
                                            finished_at=started + timedelta(seconds=1), status='success', host=host))
        self.db.session.commit()

    def page(self):
        response = self.client.get('/config/job-health')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_last_run_shows_its_process(self):
        self.add_run(datetime.now(timezone.utc) - timedelta(hours=1), 'example-dashboard-scheduler-abc:7')
        page = self.page()
        self.assertIn('data-job-host="example-dashboard-scheduler-abc:7"', page)
        self.assertNotIn('data-double-fire-hosts', page)

    def test_a_double_fire_from_two_processes_names_both(self):
        started = datetime.now(timezone.utc) - timedelta(hours=1)
        self.add_run(started, 'web-a:11')
        self.add_run(started + timedelta(seconds=1), 'example-dashboard-scheduler-abc:7')
        page = self.page()
        self.assertIn('data-double-fire-hosts="example-dashboard-scheduler-abc:7 web-a:11"', page)
        self.assertIn('Processes in the last 24 hours', page)

    def test_a_run_from_before_the_migration_shows_no_host(self):
        self.add_run(datetime.now(timezone.utc) - timedelta(hours=1), None)
        self.assertNotIn('data-job-host=', self.page())


if __name__ == '__main__':
    unittest.main()
