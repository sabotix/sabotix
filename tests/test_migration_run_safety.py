"""run_migrations must do nothing when it cannot tell what has been applied.

Dev, 2026-09-24: during a rolling deploy the database ran out of connection
slots. The per-migration "already applied?" check answered False to any error,
so one worker re-ran migrations from 001; the first to get a connection was
034, whose backfill approves every pending risk acceptance. One human request
ended up "approved" with no approver. That worker had also proceeded without
the migration lock, because a failed lock check logged "Proceeding.".
"""
import os
import sys
import unittest
from unittest.mock import patch

from sqlalchemy.exc import OperationalError
from sqlalchemy import inspect, text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support


def _slots_exhausted(*_args, **_kwargs):
    raise OperationalError(
        'SELECT 1', {}, Exception('remaining connection slots are reserved'))


class MigrationRunSafetyTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services import migration_service as ms

        self.ms = ms
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        ms.run_migrations(self.app)
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _forget(self, *names):
        from models import Migration
        self.db.session.query(Migration).filter(Migration.name.in_(names)).delete(
            synchronize_session=False)
        self.db.session.commit()

    def test_unreadable_history_runs_no_migration(self):
        with patch.object(self.ms, '_applied_migrations', side_effect=_slots_exhausted), \
                patch.object(self.ms, '_migrate_001_initial_rbac') as first, \
                patch.object(self.ms, '_migrate_034_add_risk_acceptance_approval_fields') as ra_backfill:
            self.ms.run_migrations(self.app)

        first.assert_not_called()
        ra_backfill.assert_not_called()

    def test_failed_lock_check_skips_instead_of_proceeding_unlocked(self):
        self.app.config['TESTING'] = False
        env = {k: v for k, v in os.environ.items() if k != 'TESTING'}
        with patch.dict(os.environ, env, clear=True), \
                patch('sqlalchemy.engine.Engine.connect', side_effect=_slots_exhausted), \
                patch.object(self.ms, '_applied_migrations') as history:
            self.ms.run_migrations(self.app)

        history.assert_not_called()

    def test_connection_loss_stops_the_run_before_later_migrations(self):
        self._forget('120_add_import_actor_provenance', '121_add_audit_write_failure_health')

        with patch.object(self.ms, '_migrate_120_add_import_actor_provenance',
                          side_effect=_slots_exhausted), \
                patch.object(self.ms, '_migrate_121_add_audit_write_failure_health') as later:
            self.ms.run_migrations(self.app)

        later.assert_not_called()

    def test_an_ordinary_migration_error_still_moves_on(self):
        # Unchanged behaviour: a migration that is itself broken is logged and
        # the run continues, so one bad migration does not block the rest.
        self._forget('120_add_import_actor_provenance', '121_add_audit_write_failure_health')

        with patch.object(self.ms, '_migrate_120_add_import_actor_provenance',
                          side_effect=ValueError('broken migration')), \
                patch.object(self.ms, '_migrate_121_add_audit_write_failure_health') as later:
            self.ms.run_migrations(self.app)

        later.assert_called_once()

    def test_history_is_read_from_migration_history(self):
        applied = self.ms._applied_migrations()
        self.assertIn('034_add_risk_acceptance_approval_fields', applied)
        self.assertIn('121_add_audit_write_failure_health', applied)

    def test_034_backfills_only_when_it_adds_status(self):
        from datetime import datetime
        from models.native import NativeRiskAcceptance

        created_at = datetime(2020, 1, 2, 3, 4, 5)
        legacy = NativeRiskAcceptance(name='pre-034 acceptance', created_at=created_at)
        self.db.session.add(legacy)
        self.db.session.commit()
        legacy_id = legacy.id
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            for column in ('status', 'approved_by_id', 'approved_at', 'rejection_reason'):
                # Fixed test-owned identifiers, emulating the pre-034 schema.
                conn.execute(text(f'ALTER TABLE n_risk_acceptance DROP COLUMN {column}'))

        self.ms._migrate_034_add_risk_acceptance_approval_fields(self.app)
        with self.db.engine.connect() as conn:
            row = conn.execute(text('SELECT status, approved_at FROM n_risk_acceptance WHERE id = :id'),
                               {'id': legacy_id}).one()
        self.assertEqual(tuple(row), ('approved', created_at))
        self.assertTrue({'status', 'approved_by_id', 'approved_at', 'rejection_reason'} <=
                        {c['name'] for c in inspect(self.db.engine).get_columns('n_risk_acceptance')})

        # Normal use creates new pending requests after the historical backfill.
        for status in ('pending', 'rejected', 'approved'):
            self.db.session.add(NativeRiskAcceptance(name=f'post-034 {status}', status=status,
                                                     approved_at=None))
        self.db.session.commit()
        self.db.session.remove()

        def snapshot():
            with self.db.engine.connect() as conn:
                return [tuple(row) for row in conn.execute(text(
                    'SELECT id, status, approved_by_id, approved_at, rejection_reason '
                    'FROM n_risk_acceptance ORDER BY id'))]

        expected = snapshot()
        for _ in range(2):
            self.ms._migrate_034_add_risk_acceptance_approval_fields(self.app)
            self.assertEqual(snapshot(), expected)

    def test_072_backfills_only_when_it_adds_status(self):
        from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                                   NativeTest, NativeTestImport)

        product = NativeProduct(name='migration-072 product')
        project = NativeProject(name='migration-072 project', product=product)
        environment = NativeEnvironment(name='migration-072 environment', product=project)
        test = NativeTest(environment=environment)
        legacy = NativeTestImport(test=test)
        self.db.session.add(legacy)
        self.db.session.commit()
        legacy_id, test_id = legacy.id, test.id
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_test_import DROP COLUMN status'))
            conn.execute(text('ALTER TABLE n_test_import DROP COLUMN diagnostics'))

        self.ms._migrate_072_add_test_import_status(self.app)
        with self.db.engine.connect() as conn:
            row = conn.execute(text('SELECT status, diagnostics FROM n_test_import WHERE id = :id'),
                               {'id': legacy_id}).one()
        self.assertEqual(tuple(row), ('legacy', None))

        for status in ('ok', 'incomplete', 'unknown', 'format_invalid'):
            self.db.session.add(NativeTestImport(test_id=test_id, status=status,
                                                 diagnostics=f'current {status}'))
        self.db.session.commit()
        self.db.session.remove()

        def snapshot():
            with self.db.engine.connect() as conn:
                return [tuple(row) for row in conn.execute(text(
                    'SELECT id, status, diagnostics FROM n_test_import ORDER BY id'))]

        expected = snapshot()
        for _ in range(2):
            self.ms._migrate_072_add_test_import_status(self.app)
            self.assertEqual(snapshot(), expected)


if __name__ == '__main__':
    unittest.main()
