"""AUDIT-03 — durable, secret-safe scan import provenance."""
import io
import json
import os
import sys
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from sqlalchemy import event

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support
from tests import sql_counter


TRIVY_REPORT = json.dumps({
    'SchemaVersion': 2,
    'ArtifactName': 'audit-image:latest',
    'ArtifactType': 'container_image',
    'Results': [{'Target': 'app', 'Vulnerabilities': [{
        'VulnerabilityID': 'CVE-2026-10001',
        'PkgName': 'audit-package',
        'InstalledVersion': '1.0.0',
        'Severity': 'HIGH',
        'Description': 'Audit provenance test',
    }]}],
}).encode()


def multipart(*, build_id='build-1', payload=TRIVY_REPORT):
    return {
        'product_name': 'AuditProject',
        'project_name': 'Production',
        'environment': 'prod',
        'scan_type': 'Trivy Scan',
        'test_title': 'Trivy Container Scan',
        'service': 'audit-service',
        'branch_tag': 'main',
        'commit_hash': 'a' * 40,
        'build_id': build_id,
        'file': (io.BytesIO(payload), 'trivy.json'),
    }


class AuditImportProvenanceTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations

        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        self.client = self.app.test_client()

        from models import db, User
        self.db = db
        self.admin = User(
            id='audit-import-admin', name='Audit Import Admin',
            email='audit-import-admin@example.com')
        self.admin.role = 'admin'
        self.db.session.add(self.admin)
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login_admin(self):
        with self.client.session_transaction() as session:
            session['_user_id'] = self.admin.id
            session['_fresh'] = True

    def _post(self, raw_token, *, build_id='build-1', payload=TRIVY_REPORT):
        return self.client.post(
            '/api/v2/import-scan/',
            headers={'X-API-Key': raw_token},
            data=multipart(build_id=build_id, payload=payload),
            content_type='multipart/form-data',
        )

    def test_two_tokens_and_replay_keep_the_correct_historical_identity(self):
        from models.dashboard import AuditLog
        from models.native import NativeTestImport
        from services.api_token_service import generate_api_token, revoke_api_token

        token_one, raw_one = generate_api_token(
            'pipeline-alpha', scopes='import',
            created_by_email='creator-not-actor@example.com', all_projects=True)
        token_two, raw_two = generate_api_token(
            'pipeline-beta', scopes='import',
            created_by_email='other-creator@example.com', all_projects=True)

        first = self._post(raw_one, build_id='build-1')
        replay = self._post(raw_two, build_id='build-1')
        second = self._post(raw_two, build_id='build-2')
        self.assertEqual((first.status_code, replay.status_code, second.status_code),
                         (201, 201, 201))

        first_body = first.get_json()
        replay_body = replay.get_json()
        second_body = second.get_json()
        self.assertEqual(first_body['import_id'], replay_body['import_id'])
        self.assertTrue(replay_body['idempotent_replay'])
        self.assertNotEqual(first_body['import_id'], second_body['import_id'])

        first_import = self.db.session.get(NativeTestImport, first_body['import_id'])
        second_import = self.db.session.get(NativeTestImport, second_body['import_id'])
        self.assertEqual(
            (first_import.initiator_type, first_import.initiator_name,
             first_import.api_token_id, first_import.api_token_prefix),
            ('api_token', 'pipeline-alpha', token_one.id, token_one.token_prefix),
        )
        self.assertEqual(second_import.api_token_id, token_two.id)
        self.assertEqual(first_import.executor_name, 'API import service')
        self.assertEqual(first_import.import_channel, 'api_v2')

        replay_audit = AuditLog.query.filter_by(
            action='api_import_replay', target_id=str(first_import.id)).one()
        self.assertEqual(replay_audit.user_name, 'pipeline-beta')
        self.assertEqual(replay_audit.api_token_id, token_two.id)
        self.assertIsNone(replay_audit.user_id)
        self.assertEqual(replay_audit.user_email, '')

        self.assertTrue(revoke_api_token(token_one.id))
        self._login_admin()
        page = self.client.get('/config/audit')
        body = page.data.decode()
        self.assertEqual(page.status_code, 200)
        self.assertIn('pipeline-alpha', body)
        self.assertIn(f'Token #{token_one.id}', body)
        self.assertIn(token_one.token_prefix, body)
        self.assertNotIn(raw_one, body)
        self.assertNotIn(token_one.token_hash, body)

        project_id = first_import.test.environment.product_id
        project_page = self.client.get(f'/project/{project_id}')
        project_body = project_page.data.decode()
        self.assertEqual(project_page.status_code, 200)
        self.assertIn('Detailed Import History', project_body)
        self.assertIn('pipeline-alpha', project_body)
        self.assertIn(token_one.token_prefix, project_body)
        self.assertIn(f'#{token_one.id}', project_body)

    def test_legacy_key_is_labeled_without_inventing_a_token_id(self):
        from models.dashboard import AuditLog
        from models.native import NativeTestImport
        from services.settings_service import SettingsService

        raw_legacy = 'legacy-import-secret-value'
        SettingsService().set('API_KEY', raw_legacy)
        response = self._post(raw_legacy, build_id='legacy-build')
        self.assertEqual(response.status_code, 201)

        import_row = self.db.session.get(
            NativeTestImport, response.get_json()['import_id'])
        self.assertEqual(import_row.initiator_type, 'legacy_api_key')
        self.assertEqual(import_row.initiator_name, 'legacy-api_key')
        self.assertIsNone(import_row.api_token_id)
        self.assertEqual(import_row.api_token_prefix, 'legacy')

        audit = AuditLog.query.filter_by(
            action='api_import_scan', target_id=str(import_row.id)).one()
        self.assertEqual(audit.actor_type, 'api_token')
        self.assertIsNone(audit.api_token_id)
        self.assertEqual(audit.api_token_prefix, 'legacy')
        self.assertNotIn(raw_legacy, audit.detail)

    def test_invalid_report_is_a_rejection_event_not_a_success(self):
        from models.dashboard import AuditLog
        from services.api_token_service import generate_api_token

        token, raw = generate_api_token('invalid-report-client', scopes='import', all_projects=True)
        response = self._post(raw, build_id='invalid', payload=b'not a trivy report')
        self.assertEqual(response.status_code, 422)
        import_id = response.get_json()['import_id']

        rejected = AuditLog.query.filter_by(
            action='api_import_rejected', target_id=str(import_id)).one()
        self.assertEqual(rejected.api_token_id, token.id)
        self.assertIsNone(AuditLog.query.filter_by(
            action='api_import_scan', target_id=str(import_id)).first())

    def test_audit_insert_failure_rolls_back_the_import(self):
        """An API import cannot become durable without its audit principal."""
        from models.dashboard import AuditLog
        from models.native import NativeTestImport
        from services.api_token_service import generate_api_token

        _token, raw = generate_api_token('atomic-import-client', scopes='import', all_projects=True)
        before = self.db.session.query(NativeTestImport).count()

        def reject_audit(_mapper, _connection, _target):
            raise RuntimeError('injected import audit failure')

        event.listen(AuditLog, 'before_insert', reject_audit)
        try:
            response = self._post(raw, build_id='atomic-failure')
        finally:
            event.remove(AuditLog, 'before_insert', reject_audit)

        self.assertEqual(response.status_code, 500)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(NativeTestImport).count(), before)
        self.assertEqual(
            self.db.session.query(AuditLog)
            .filter_by(action='api_import_scan').count(), 0)

    def test_manual_scan_callback_carries_initiator_and_executor_separately(self):
        from models.native import NativeEnvironment, NativeProject
        from services.manual_scan_callback_service import _import_payload

        project = NativeProject(name='CallbackProject')
        self.db.session.add(project)
        self.db.session.flush()
        environment = NativeEnvironment(
            product_id=project.id, name='CallbackEnv', type='ci_cd')
        self.db.session.add(environment)
        self.db.session.commit()

        job = SimpleNamespace(
            id=71, environment_id=environment.id, project_id=project.id,
            ref='main', commit_sha='b' * 40,
            config_snapshot={'service': 'manual-scan'},
            requested_by_id='api:pipeline-gamma',
            requested_by_name='pipeline-gamma',
            requested_by_email='token-owner@example.com',
            requested_by_role='api_token', requested_by_actor_type='api_token',
            requested_by_token_id=37, requested_by_token_prefix='sec_live_ab1',
        )
        task = SimpleNamespace(id=72, scanner='Trivy', scanner_version='1.2.3')
        captured = {}

        class FakeImporter:
            def reimport_scan(self, **kwargs):     # RUNSCAN-01: a repository job re-imports
                captured.update(kwargs)
                return SimpleNamespace(id=99)

        result = _import_payload(
            self.db.session, job, task, b'{}', 'report.json', 0,
            import_service=FakeImporter())
        provenance = captured['provenance']
        self.assertEqual(result.id, 99)
        self.assertEqual(provenance.channel, 'manual_scan_callback')
        self.assertEqual(provenance.executor_name, 'Manual scan callback')
        self.assertEqual(provenance.actor.name, 'pipeline-gamma')
        self.assertEqual(provenance.actor.api_token_id, 37)
        self.assertEqual(provenance.actor.api_token_prefix, 'sec_live_ab1')

    def test_full_audit_page_loads_all_import_context_in_one_query(self):
        from models.dashboard import AuditLog
        from models.native import (
            NativeEnvironment, NativeProject, NativeScanTool, NativeTest,
            NativeTestImport,
        )

        project = NativeProject(name='BatchContextProject')
        self.db.session.add(project)
        self.db.session.flush()
        environment = NativeEnvironment(product_id=project.id, name='BatchEnv')
        tool = NativeScanTool(name='BatchScanner')
        self.db.session.add_all([environment, tool])
        self.db.session.flush()
        test = NativeTest(
            environment_id=environment.id, scan_tool_id=tool.id,
            title='Batch test')
        self.db.session.add(test)
        self.db.session.flush()
        for index in range(100):
            import_row = NativeTestImport(
                test_id=test.id, status='ok', import_channel='api_v2',
                initiator_type='api_token', initiator_name='batch-token',
                api_token_id=41, api_token_prefix='sec_live_bat',
                executor_name='API import service')
            self.db.session.add(import_row)
            self.db.session.flush()
            self.db.session.add(AuditLog(
                user_name='batch-token', user_email='', user_role='api_token',
                actor_type='api_token', api_token_id=41,
                api_token_prefix='sec_live_bat', action='api_import_scan',
                target_type='test_import', target_id=str(import_row.id),
                detail=f'batch import {index}',
                timestamp=datetime.now(timezone.utc),
            ))
        self.db.session.commit()
        self._login_admin()

        with sql_counter.statements(self.db.engine, kinds=('select',)) as statements:
            response = self.client.get('/config/audit')

        self.assertEqual(response.status_code, 200)
        context_queries = [sql for sql in statements if 'n_test_import' in sql]
        self.assertEqual(len(context_queries), 1, context_queries)
        self.assertEqual(
            response.data.count(b'data-audit-detail-template='), 100)


if __name__ == '__main__':
    unittest.main()
