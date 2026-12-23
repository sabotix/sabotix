"""
tests/test_audit_siem_delivery.py — Verification of transactional outbox SIEM delivery (AUDIT-05).
"""
import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, MagicMock

from tests import pg_support


class AuditSiemDeliveryTestCase(unittest.TestCase):
    """Verify transactional outbox staging, claiming, delivery, retry and deduplication for SIEM."""

    def setUp(self):
        pg_support.reset_schema()
        os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db
        self.db = db
        from models.native import NativeLifecycleOutbox
        from models.dashboard import AuditLog, User
        self.Outbox = NativeLifecycleOutbox
        self.AuditLog = AuditLog
        self.User = User

        # Staging happens only while SIEM forwarding runs in this process. The
        # service is installed without start(): no socket, no worker thread.
        from services import siem_service
        self.siem_service = siem_service
        self._previous_siem = siem_service._siem
        siem_service._siem = siem_service.SiemService('127.0.0.1', 55514, app=self.app)
        self.addCleanup(setattr, siem_service, '_siem', self._previous_siem)

        self.user = User(id='u-siem-1', name='Security Auditor', email='auditor@secops.local')
        self.user.role = 'sec_admin'
        self.db.session.add(self.user)
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_rollback_leaves_no_siem_outbox_obligation(self):
        """If a transaction is rolled back, the staged SIEM outbox row must also be rolled back."""
        from utils.audit import log_action, human_actor
        actor = human_actor(self.user)

        log_action('role_change', target_type='user', target_id='u-99',
                   detail='Promoted user', session=self.db.session, commit=False, actor=actor)
        self.db.session.rollback()

        outbox_count = self.db.session.query(self.Outbox).filter_by(destination='siem').count()
        audit_count = self.db.session.query(self.AuditLog).count()
        self.assertEqual(outbox_count, 0, "Rolled back transaction must not leave a SIEM outbox row")
        self.assertEqual(audit_count, 0)

    def test_commit_creates_staged_siem_outbox_obligation(self):
        """When an audit log is committed, an outbox row is staged with destination='siem'."""
        from utils.audit import log_action, human_actor
        actor = human_actor(self.user)

        entry = log_action('role_change', target_type='user', target_id='u-99',
                           detail='Promoted user', session=self.db.session, commit=False, actor=actor)
        self.db.session.commit()

        outbox_row = self.db.session.query(self.Outbox).filter_by(
            destination='siem',
            event_key=f"audit:{entry.id}",
        ).first()

        self.assertIsNotNone(outbox_row, "Committed audit entry must stage an outbox row")
        self.assertEqual(outbox_row.status, self.Outbox.STATUS_PENDING)
        self.assertEqual(outbox_row.attempts, 0)

        payload = json.loads(outbox_row.payload_json)
        self.assertEqual(payload['audit_id'], entry.id)
        self.assertEqual(payload['action'], 'role_change')
        self.assertEqual(payload['actor_type'], 'human')
        self.assertEqual(payload['user_email'], 'auditor@secops.local')
        self.assertEqual(payload['user_role'], 'sec_admin')

    def test_direct_audit_log_writers_stage_siem_obligation(self):
        """Direct writers adding AuditLog directly to a session stage an outbox row on commit."""
        audit = self.AuditLog(
            user_id=self.user.id,
            user_name=self.user.name,
            user_email=self.user.email,
            user_role=self.user.role,
            actor_type='human',
            action='ai_review_override',
            target_type='finding',
            target_id='456',
            detail='Overrode AI finding classification',
        )
        self.db.session.add(audit)
        self.db.session.commit()

        outbox_row = self.db.session.query(self.Outbox).filter_by(
            destination='siem',
            event_key=f"audit:{audit.id}",
        ).first()
        self.assertIsNotNone(outbox_row)
        self.assertEqual(outbox_row.event_type, 'audit_log')

    def test_multi_worker_claim_is_atomic(self):
        """Two concurrent workers claiming SIEM obligations: exactly one wins each row."""
        from utils.audit import log_action, human_actor
        from services import outbox_service

        actor = human_actor(self.user)
        entry = log_action('settings_update', target_type='system_setting', target_id='SIEM_HOST',
                           detail='Updated SIEM host', session=self.db.session, commit=False, actor=actor)
        self.db.session.commit()

        first = outbox_service.claim_batch(self.db.session, destination='siem', owner='worker-alpha', limit=10)
        second = outbox_service.claim_batch(self.db.session, destination='siem', owner='worker-beta', limit=10)

        self.assertEqual(len(first), 1)
        self.assertEqual(first[0].event_key, f"audit:{entry.id}")
        self.assertEqual(second, [], "Second worker must not claim an already processing row")

    def test_lease_expiration_and_recovery(self):
        """If a worker crashes mid-delivery, its expired lease is reclaimed by another worker."""
        from utils.audit import log_action, human_actor
        from services import outbox_service

        actor = human_actor(self.user)
        entry = log_action('secret_reveal', target_type='api_token', target_id='1',
                           detail='Revealed token prefix', session=self.db.session, commit=False, actor=actor)
        self.db.session.commit()

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        claimed = outbox_service.claim_batch(self.db.session, destination='siem', owner='dead-worker',
                                             lease_seconds=2, now=now)
        self.assertEqual(len(claimed), 1)

        # Before lease expires: second worker cannot claim
        self.assertEqual(outbox_service.claim_batch(self.db.session, destination='siem', owner='live-worker', now=now), [])

        # After lease expires: live worker reclaims it
        later = now + timedelta(seconds=5)
        recovered = outbox_service.claim_batch(self.db.session, destination='siem', owner='live-worker', now=later)
        self.assertEqual(len(recovered), 1)
        self.assertEqual(recovered[0].lease_owner, 'live-worker')

    def test_delivery_success_marks_delivered(self):
        """Successful transmission updates status to delivered and clears lease."""
        from utils.audit import log_action, human_actor
        from services.siem_service import SiemService

        actor = human_actor(self.user)
        entry = log_action('login', target_type='user', target_id=self.user.id,
                           detail='User login success', session=self.db.session, commit=False, actor=actor)
        self.db.session.commit()

        siem = SiemService('127.0.0.1', 55514, protocol='udp', fmt='leef', app=self.app)
        with patch.object(siem, '_transmit', return_value=None):
            delivered, failed = siem.deliver_outbox_batch(self.db.session, owner='test-owner')

        self.assertEqual(delivered, 1)
        self.assertEqual(failed, 0)

        row = self.db.session.query(self.Outbox).filter_by(event_key=f"audit:{entry.id}").first()
        self.assertEqual(row.status, self.Outbox.STATUS_DELIVERED)
        self.assertIsNotNone(row.delivered_at)
        self.assertIsNone(row.lease_owner)

    def test_delivery_failure_increments_attempts_and_enters_backoff(self):
        """Failed transmission increments attempts, applies backoff, and leaves row retryable."""
        from utils.audit import log_action, human_actor
        from services.siem_service import SiemService, SiemDeliveryError

        actor = human_actor(self.user)
        entry = log_action('logout', target_type='user', target_id=self.user.id,
                           detail='User logged out', session=self.db.session, commit=False, actor=actor)
        self.db.session.commit()

        siem = SiemService('127.0.0.1', 55514, protocol='tcp', fmt='cef', app=self.app)
        with patch.object(siem, '_transmit', side_effect=SiemDeliveryError("Connection refused")):
            delivered, failed = siem.deliver_outbox_batch(self.db.session, owner='test-owner')

        self.assertEqual(delivered, 0)
        self.assertEqual(failed, 1)

        row = self.db.session.query(self.Outbox).filter_by(event_key=f"audit:{entry.id}").first()
        self.assertEqual(row.status, self.Outbox.STATUS_FAILED)
        self.assertEqual(row.attempts, 1)
        self.assertIn("Connection refused", row.last_error)
        self.assertIsNotNone(row.next_attempt_at)

    def test_delivery_exhaustion_dead_letters(self):
        """A row failing more than MAX_ATTEMPTS transitions to dead_letter."""
        from utils.audit import log_action, human_actor
        from services import outbox_service

        actor = human_actor(self.user)
        entry = log_action('note_delete', target_type='note', target_id='12',
                           detail='Deleted note', session=self.db.session, commit=False, actor=actor)
        self.db.session.commit()

        row = self.db.session.query(self.Outbox).filter_by(event_key=f"audit:{entry.id}").first()

        for attempt in range(outbox_service.MAX_ATTEMPTS):
            claimed = outbox_service.claim_batch(self.db.session, destination='siem', owner='w1',
                                                 now=datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=attempt))
            self.assertEqual(len(claimed), 1)
            status = outbox_service.mark_failed(self.db.session, row.id, f"error {attempt}", owner='w1',
                                                now=datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=attempt))

        self.assertEqual(status, self.Outbox.STATUS_DEAD_LETTER)
        self.db.session.expire_all()
        refreshed = self.db.session.get(self.Outbox, row.id)
        self.assertEqual(refreshed.status, self.Outbox.STATUS_DEAD_LETTER)

    def _staged(self, action='mapping_add'):
        from utils.audit import log_action, human_actor
        entry = log_action(action, target_type='mapping', target_id='5', detail='Added mapping',
                           session=self.db.session, commit=False, actor=human_actor(self.user))
        self.db.session.commit()
        return self.db.session.query(self.Outbox).filter_by(event_key=f"audit:{entry.id}").one()

    def test_siem_off_stages_nothing(self):
        """With SIEM off nothing would consume the row, so none is written."""
        self.siem_service._siem = None
        from utils.audit import log_action, human_actor
        log_action('mapping_add', target_type='mapping', target_id='5', detail='x',
                   session=self.db.session, commit=False, actor=human_actor(self.user))
        self.db.session.commit()
        self.assertEqual(self.db.session.query(self.AuditLog).count(), 1)
        self.assertEqual(self.db.session.query(self.Outbox).count(), 0)

    def test_a_committed_audit_event_is_transmitted_exactly_once(self):
        """R1: the in-memory queue used to send it too, so the SIEM got it twice."""
        from utils.audit import log_action, human_actor
        siem = self.siem_service._siem
        log_action('role_change', target_type='user', target_id='u-99', detail='Promoted',
                   actor=human_actor(self.user))   # committing mode: forwards after commit

        self.assertTrue(siem._queue.empty(), 'the audit entry was queued for a second send')
        self.assertTrue(siem._wake_event.is_set(), 'the worker was not woken')
        with patch.object(siem, '_transmit') as transmit:
            siem.deliver_outbox_batch(self.db.session, owner='w')
            siem.deliver_outbox_batch(self.db.session, owner='w')
        self.assertEqual(transmit.call_count, 1)

    def test_a_staging_failure_is_recorded_not_swallowed(self):
        """R3: the audit row survives, and Job Health sees that SIEM will not get it."""
        from models.dashboard import AuditWriteFailure
        from utils.audit import log_action, system_actor
        with patch('services.outbox_service.enqueue_audit_outbox', side_effect=RuntimeError('boom')):
            audit = log_action('bulk_action', target_type='finding', target_id='7', detail='x',
                               session=self.db.session, commit=False, actor=system_actor('test'))
            self.db.session.commit()

        self.assertIsNotNone(self.db.session.get(self.AuditLog, audit.id))
        self.assertEqual(self.db.session.query(self.Outbox).count(), 0)
        failure = self.db.session.query(AuditWriteFailure).one()
        self.assertEqual(failure.action, 'siem_stage:bulk_action')
        self.assertEqual(failure.target_id, '7')

    def test_prune_deletes_old_delivered_rows(self):
        from services import outbox_service
        old = self._staged()
        fresh = self._staged('mapping_delete')
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        for row in outbox_service.claim_batch(self.db.session, destination='siem', owner='w', now=now):
            outbox_service.mark_delivered(self.db.session, row.id, 'w', now=now)
        old.delivered_at = now - timedelta(hours=73)
        self.db.session.commit()
        old_id, fresh_id = old.id, fresh.id

        deleted, retired = self.siem_service.prune_siem_outbox(self.db.session, siem_running=True)

        self.assertEqual((deleted, retired), (1, 0))
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(self.Outbox, old_id))
        self.assertIsNotNone(self.db.session.get(self.Outbox, fresh_id))

    def test_prune_never_retires_a_backlog_while_siem_is_on(self):
        """R6: a row that is only behind is left to backoff and MAX_ATTEMPTS."""
        row = self._staged()
        row.created_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=100)
        self.db.session.commit()

        self.assertEqual(self.siem_service.prune_siem_outbox(self.db.session, siem_running=True), (0, 0))
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(self.Outbox, row.id).status, self.Outbox.STATUS_PENDING)

    def test_prune_retires_undelivered_rows_past_retention_while_siem_is_off(self):
        """Re-enabling SIEM replays at most the retention window."""
        old = self._staged()
        recent = self._staged('mapping_delete')
        old.created_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=80)
        self.db.session.commit()
        settings = MagicMock()
        settings.get.side_effect = lambda k, default=None: '72' if k == 'SIEM_OUTBOX_RETENTION_HOURS' else default

        deleted, retired = self.siem_service.prune_siem_outbox(
            self.db.session, settings=settings, siem_running=False)

        self.assertEqual((deleted, retired), (0, 1))
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(self.Outbox, old.id).status, self.Outbox.STATUS_DEAD_LETTER)
        self.assertEqual(self.db.session.get(self.Outbox, recent.id).status, self.Outbox.STATUS_PENDING)

    def test_siem_payload_formatting_and_identity_fields(self):
        """SIEM message builders in LEEF, CEF and JSON include auditId, eventKey, and escaped fields."""
        from services.siem_service import SiemService

        siem_leef = SiemService('127.0.0.1', 514, protocol='udp', fmt='leef', app=self.app)
        siem_cef = SiemService('127.0.0.1', 514, protocol='tcp', fmt='cef', app=self.app)
        siem_json = SiemService('127.0.0.1', 514, protocol='udp', fmt='json', app=self.app)

        payload = {
            'audit_id': 9999,
            'action': 'review_case_resolved',
            'actor_type': 'api_token',
            'api_token_id': 7,
            'api_token_prefix': 'secops_tok',
            'user_name': 'CI Token',
            'user_email': 'ci@secops.local',
            'user_role': 'api_token',
            'target_type': 'review_case',
            'target_id': '42',
            'detail': 'Resolved false positive finding\nVerified via Semgrep',
            'ip_address': '10.0.0.5',
            'occurred_at': '2026-09-24T12:00:00Z',
        }

        # LEEF test
        leef_bytes = siem_leef._build(('audit', payload))
        leef_str = leef_bytes.decode('utf-8')
        self.assertIn('auditId=9999', leef_str)
        self.assertIn('eventKey=audit:9999', leef_str)
        self.assertIn('actorType=api_token', leef_str)
        self.assertIn('apiTokenId=7', leef_str)
        self.assertIn('apiTokenPrefix=secops_tok', leef_str)
        self.assertIn('1014', leef_str)  # review_case_resolved event ID

        # CEF test
        cef_bytes = siem_cef._build(('audit', payload))
        cef_str = cef_bytes.decode('utf-8')
        self.assertIn('auditId=9999', cef_str)
        self.assertIn('eventKey=audit:9999', cef_str)
        self.assertIn('actorType=api_token', cef_str)
        self.assertIn('apiTokenId=7', cef_str)
        self.assertIn('1014', cef_str)

        # JSON test
        json_bytes = siem_json._build(('audit', payload))
        json_str = json_bytes.decode('utf-8')
        # Extract syslog message body
        json_body = json_str[json_str.index('{'):]
        data = json.loads(json_body)
        self.assertEqual(data['auditId'], '9999')
        self.assertEqual(data['eventKey'], 'audit:9999')
        self.assertEqual(data['actorType'], 'api_token')
        self.assertEqual(data['apiTokenId'], '7')
        self.assertEqual(data['action'], 'review_case_resolved')


if __name__ == '__main__':
    unittest.main()
