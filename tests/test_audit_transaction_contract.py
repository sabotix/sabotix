"""AUDIT-04 — transaction ownership and visible best-effort failures."""
import os
import sys
import unittest
from unittest.mock import patch

from sqlalchemy import event

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support


class AuditTransactionContractTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations

        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_best_effort_audit_does_not_commit_callers_pending_change(self):
        from models import AuditLog, SystemSetting
        from utils.audit import log_action, system_actor

        self.db.session.add(SystemSetting(
            key='AUDIT_PENDING_PROBE', value='must-roll-back',
            description='AUDIT-04 transaction probe'))

        entry = log_action(
            'informational_probe', target_type='test', target_id='pending',
            actor=system_actor('AUDIT-04 test'))
        self.assertIsNotNone(entry)
        self.db.session.rollback()

        self.assertIsNone(self.db.session.get(SystemSetting, 'AUDIT_PENDING_PROBE'))
        self.assertEqual(
            self.db.session.query(AuditLog).filter_by(action='informational_probe').count(), 1)

    def test_best_effort_failure_is_visible_and_caller_session_stays_usable(self):
        from models import AuditLog, AuditWriteFailure, SystemSetting
        from utils.audit import log_action, system_actor

        def reject_audit(_mapper, _connection, _target):
            raise RuntimeError('injected audit insert failure')

        event.listen(AuditLog, 'before_insert', reject_audit)
        try:
            entry = log_action(
                'lost_probe', target_type='test', target_id='failure',
                actor=system_actor('AUDIT-04 test'))
        finally:
            event.remove(AuditLog, 'before_insert', reject_audit)

        self.assertIsNone(entry)
        failure = (self.db.session.query(AuditWriteFailure)
                   .filter_by(action='lost_probe').one())
        self.assertEqual(failure.error, 'RuntimeError')
        from services.job_health_service import get_audit_write_health
        health = get_audit_write_health()
        self.assertEqual(health['count'], 1)
        self.assertEqual(health['latest'].action, 'lost_probe')

        self.db.session.add(SystemSetting(
            key='AUDIT_SESSION_REUSABLE', value='yes',
            description='AUDIT-04 PostgreSQL abort probe'))
        self.db.session.commit()
        self.assertEqual(
            self.db.session.get(SystemSetting, 'AUDIT_SESSION_REUSABLE').value, 'yes')

    def test_best_effort_audit_never_raises_when_no_engine_is_reachable(self):
        # A Flask app that was never registered with this SQLAlchemy instance
        # makes db.engine itself raise. Opening the isolated session outside
        # the try once turned four already-successful connection tests in
        # routes/config.py into "Connection Failed".
        from flask import Flask
        from utils.audit import log_action, system_actor

        with Flask('unbound').app_context():
            entry = log_action('unbound_probe', target_type='test',
                               actor=system_actor('AUDIT-04 test'))

        self.assertIsNone(entry)

    def test_atomic_audit_failure_rolls_back_business_change(self):
        from models import AuditLog, SystemSetting
        from utils.audit import commit_audited_transaction, system_actor

        def reject_audit(_mapper, _connection, _target):
            raise RuntimeError('injected atomic audit failure')

        self.db.session.add(SystemSetting(
            key='AUDIT_ATOMIC_PROBE', value='must-not-commit',
            description='AUDIT-04 atomic rollback probe'))
        event.listen(AuditLog, 'before_insert', reject_audit)
        try:
            with self.assertRaisesRegex(RuntimeError, 'injected atomic audit failure'):
                commit_audited_transaction(
                    'critical_probe', target_type='test', target_id='atomic',
                    session=self.db.session, actor=system_actor('AUDIT-04 test'))
        finally:
            event.remove(AuditLog, 'before_insert', reject_audit)

        self.assertIsNone(self.db.session.get(SystemSetting, 'AUDIT_ATOMIC_PROBE'))
        # The helper rolled PostgreSQL's failed transaction back; no caller-side
        # rollback is needed before the session can be used again.
        self.db.session.add(SystemSetting(
            key='AUDIT_ATOMIC_RETRY', value='ok',
            description='AUDIT-04 session recovery probe'))
        self.db.session.commit()
        self.assertIsNotNone(self.db.session.get(SystemSetting, 'AUDIT_ATOMIC_RETRY'))

    def test_postgresql_failure_is_sanitized_and_does_not_poison_caller(self):
        from models import AuditWriteFailure, SystemSetting
        from utils.audit import AuditActor, log_action

        self.db.session.add(SystemSetting(
            key='AUDIT_FK_PENDING', value='keep-pending', description='FK probe'))
        entry = log_action('fk_probe', detail='private event detail', actor=AuditActor(
            'human', 'Missing user', user_id='missing-user', role='admin'))
        self.assertIsNone(entry)
        failure = self.db.session.query(AuditWriteFailure).filter_by(action='fk_probe').one()
        self.assertIn('SQLSTATE 23503', failure.error)
        self.assertNotIn('private event detail', failure.error)
        self.assertNotIn('missing-user', failure.error)
        self.db.session.rollback()
        self.assertIsNone(self.db.session.get(SystemSetting, 'AUDIT_FK_PENDING'))

    def test_exception_messages_are_not_copied_to_failure_telemetry_or_logs(self):
        from models import AuditLog, AuditWriteFailure
        from utils.audit import log_action, system_actor

        def reject_audit(_mapper, _connection, _target):
            raise RuntimeError('Authorization: Bearer synthetic-private-token')

        event.listen(AuditLog, 'before_insert', reject_audit)
        try:
            with self.assertLogs('utils.audit', level='ERROR') as captured:
                self.assertIsNone(log_action('secret_probe', actor=system_actor('test')))
        finally:
            event.remove(AuditLog, 'before_insert', reject_audit)
        failure = self.db.session.query(AuditWriteFailure).filter_by(action='secret_probe').one()
        self.assertEqual(failure.error, 'RuntimeError')
        self.assertNotIn('synthetic-private-token', '\n'.join(captured.output))

    def test_atomic_event_is_forwarded_once_and_only_after_commit(self):
        from sqlalchemy.orm import Session
        from models import AuditLog, SystemSetting
        from utils.audit import commit_audited_transaction, system_actor

        self.db.session.add(SystemSetting(
            key='AUDIT_FORWARD_ORDER', value='committed',
            description='AUDIT-04 post-commit forwarding probe'))
        observations = []

        def observe(entry):
            reader = Session(bind=self.db.engine)
            try:
                observations.append((
                    reader.get(SystemSetting, 'AUDIT_FORWARD_ORDER') is not None,
                    reader.get(AuditLog, entry.id) is not None,
                ))
            finally:
                reader.close()

        with patch('utils.audit.forward_audit', side_effect=observe) as forward:
            commit_audited_transaction(
                'forward_order_probe', target_type='test', target_id='once',
                session=self.db.session, actor=system_actor('AUDIT-04 test'))

        forward.assert_called_once()
        self.assertEqual(observations, [(True, True)])


if __name__ == '__main__':
    unittest.main()
