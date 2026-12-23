"""TEST-HARNESS-02: a test's boot migrations do not wait on another worker's lock.

`create_app()` runs the migrations at boot, and `run_migrations` takes a
PostgreSQL advisory lock (987654321) so that only one process of a deployment
migrates. The lock is database-wide, but every pytest-xdist worker has its own
schema in the one test database: when two workers booted an app at the same
moment, the second saw "Another worker/pod is currently running migrations.
Skipping." and its schema was never migrated. 85 test files rely on the boot
migrations alone; the one that showed it was
test_lifecycle_25...::test_changing_the_portfolio_context_rescores_inheriting_children,
which scores with the default prioritization engine a migration seeds (0 without
it), whenever it ran beside test_sla / test_lifecycle_17_sla_cache /
test_perf_01_sla_policy_join.

The harness sets TESTING (tests/conftest.py), which `run_migrations` already
treats as "no lock": the schema is the worker's own, so there is nothing to
serialise. This test holds the lock from another connection, as a concurrent
worker would, and boots an app.
"""
import os
import unittest

from sqlalchemy import create_engine, text

from tests import pg_support

LOCK = 987654321


class MigrationLockTest(unittest.TestCase):

    def test_boot_migrations_run_while_another_worker_holds_the_lock(self):
        pg_support.reset_schema()
        other = create_engine(os.environ['DATABASE_URL'])
        try:
            with other.connect() as holder:
                self.assertTrue(holder.execute(text(f'SELECT pg_try_advisory_lock({LOCK})')).scalar())
                try:
                    from app import create_app
                    app = create_app()
                    with app.app_context():
                        from models import db
                        from models.native import NativePrioritizationEngine
                        default = db.session.query(NativePrioritizationEngine).filter_by(is_default=True).first()
                        self.assertIsNotNone(default, 'the boot migrations were skipped: no default engine')
                        db.session.remove()
                        db.engine.dispose()
                finally:
                    holder.execute(text(f'SELECT pg_advisory_unlock({LOCK})'))
        finally:
            other.dispose()


if __name__ == '__main__':
    unittest.main()
