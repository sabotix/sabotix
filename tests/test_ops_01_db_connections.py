"""OPS-01: production database connection hygiene (organizer decisions K2, K3, K5 = b, 2026-09-30).

- The pool recycles a connection after 30 minutes, not 2 (K2); `pre_ping` stays. Client TCP keepalives (60/10/3)
  keep an idle pooled connection's IPVS/conntrack entry alive, so its close reaches the server, and let the client
  notice a dead server. Both are code constants.
- Pool defaults 8 + 12 per worker (K3): 4 workers x 20 x 2 pods = 160 of production's 297 slots. The env overrides
  (`DB_POOL_SIZE`, `DB_MAX_OVERFLOW`) still win.
- Early warning (K5): one read of the server's client sessions against `max_connections` minus the reserved slots;
  a card on Job Health, and a 5-minute check (per-run time-windowed claim, `job_run`) that turns a crossed threshold
  into a Job Health message and a log warning. Not a readiness check: dropping a pod frees no slot.
"""
import logging
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class EngineOptionsTest(unittest.TestCase):

    def test_the_defaults(self):
        from services.db_connection_service import engine_options
        options = engine_options({})
        self.assertEqual((options['pool_recycle'], options['pool_pre_ping']), (1800, True))
        self.assertEqual((options['pool_size'], options['max_overflow'], options['pool_timeout']), (8, 12, 60))
        self.assertEqual(options['connect_args'], {'keepalives': 1, 'keepalives_idle': 60,
                                                   'keepalives_interval': 10, 'keepalives_count': 3})

    def test_the_env_still_sizes_the_pool(self):
        from services.db_connection_service import engine_options
        options = engine_options({'DB_POOL_SIZE': '3', 'DB_MAX_OVERFLOW': '4', 'DB_POOL_TIMEOUT': '9'})
        self.assertEqual((options['pool_size'], options['max_overflow'], options['pool_timeout']), (3, 4, 9))

    def test_the_ceiling(self):
        from services.db_connection_service import pool_ceiling
        self.assertEqual(pool_ceiling({}), {'workers': 4, 'per_worker': 20, 'per_pod': 80})
        self.assertEqual(pool_ceiling({'GUNICORN_WORKERS': '2', 'DB_POOL_SIZE': '5', 'DB_MAX_OVERFLOW': '5'}),
                         {'workers': 2, 'per_worker': 10, 'per_pod': 20})

    def test_levels(self):
        from services.db_connection_service import usage_level
        self.assertEqual([usage_level(n, 100) for n in (10, 79, 80, 89, 90, 100)],
                         ['ok', 'ok', 'warning', 'warning', 'critical', 'critical'])
        self.assertEqual(usage_level(5, 0), 'unknown')


class DbConnectionsTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            admin = User(id='ops_admin', name='ops_admin', email='ops_admin@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            db.session.commit()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            conn.execute(text("DELETE FROM scheduled_job_claim WHERE job_name = 'db_connection_watch'"))
            conn.execute(text("DELETE FROM scheduled_job_run WHERE job_name = 'db_connection_watch'"))

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_the_app_engine_uses_them(self):
        engine = self.db.engine
        self.assertEqual(engine.pool._recycle, 1800)
        self.assertTrue(engine.pool._pre_ping)
        with engine.connect() as conn:
            dsn = conn.connection.dbapi_connection.get_dsn_parameters()
        self.assertEqual((dsn.get('keepalives'), dsn.get('keepalives_idle'), dsn.get('keepalives_interval'),
                          dsn.get('keepalives_count')), ('1', '60', '10', '3'))

    def test_usage_reads_the_server(self):
        from services.db_connection_service import connection_usage
        usage = connection_usage(self.db.session)
        max_connections = int(self.db.session.execute(text('SHOW max_connections')).scalar())
        self.assertEqual(usage['max_connections'], max_connections)
        self.assertEqual(usage['available'], max_connections - usage['reserved'])
        self.assertGreaterEqual(usage['sessions'], usage['app_sessions'])
        self.assertGreaterEqual(usage['app_sessions'], 1)
        self.assertIn(usage['level'], ('ok', 'warning', 'critical'))

    def _watch(self, now=None, sessions=None):
        from services import db_connection_service
        if sessions is None:
            return db_connection_service.run_connection_watch(self.app, now=now)
        real = db_connection_service.connection_usage

        def fake(session):
            usage = real(session)
            usage.update(sessions=sessions, level=db_connection_service.usage_level(sessions, usage['available']))
            return usage

        with patch.object(db_connection_service, 'connection_usage', side_effect=fake):
            return db_connection_service.run_connection_watch(self.app, now=now)

    def _last_run(self):
        from models import ScheduledJobRun
        self.db.session.expire_all()
        return (self.db.session.query(ScheduledJobRun).filter_by(job_name='db_connection_watch')
                .order_by(ScheduledJobRun.id.desc()).first())

    def test_the_watch_records_a_quiet_run(self):
        usage = self._watch()
        self.assertEqual(usage['level'], 'ok')
        self.assertEqual(self._last_run().status, 'success')

    def test_the_watch_warns_near_the_limit(self):
        from services.db_connection_service import connection_usage
        available = connection_usage(self.db.session)['available']
        with self.assertLogs('services.db_connection_service', logging.WARNING) as logs:
            usage = self._watch(sessions=int(available * 0.85))
        self.assertEqual(usage['level'], 'warning')
        run = self._last_run()
        self.assertEqual(run.status, 'failed')
        self.assertRegex(run.error, r'Database connections at 8\d% \(\d+ of \d+ usable slots')
        self.assertIn('Database connections at', ' '.join(logs.output))

    def test_one_watch_per_window_across_workers(self):
        now = datetime.now(timezone.utc)
        self.assertIsNotNone(self._watch(now=now))
        self.assertIsNone(self._watch(now=now + timedelta(seconds=30)))       # another worker, same window
        self.assertIsNotNone(self._watch(now=now + timedelta(seconds=301)))   # the next window

    def test_the_scheduler_registers_it_every_five_minutes(self):
        """Every five minutes, on fixed minutes since OPS-02 R10 (services/schedule.py; tests/test_ops_02_timetable.py
        checks the registration against the timetable)."""
        from services import schedule
        self.assertEqual(schedule.cadence('db_connection_watch_job'), 300)
        self.assertEqual(schedule.TIMETABLE['db_connection_watch_job'].runs, ('db_connection_watch',))
        source = open(os.path.join(ROOT, 'app.py')).read()
        self.assertIn("@_task('db_connection_watch_job')", source)
        self.assertIn('run_connection_watch(app)', source)

    def test_job_health_shows_the_card(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'ops_admin'
            sess['_fresh'] = True
        body = client.get('/config/job-health').get_data(as_text=True)
        self.assertIn('data-db-connections="ok"', body)
        self.assertRegex(body, r'\d+ of \d+ connection slots in use')
        self.assertIn('80 per pod', body)


if __name__ == '__main__':
    unittest.main()
