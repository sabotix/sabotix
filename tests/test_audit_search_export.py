"""
tests/test_audit_search_export.py — Verification of audit search, filters and export (AUDIT-06).
"""
import csv
import io
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from tests import pg_support


class AuditSearchExportTestCase(unittest.TestCase):
    """Verify audit log filtering, pagination, deterministic sorting, and CSV export."""

    def setUp(self):
        pg_support.reset_schema()
        os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db
        self.db = db
        from models.dashboard import AuditLog, User
        self.AuditLog = AuditLog
        self.User = User

        # Users
        self.admin = User(id='u-admin', name='Admin User', email='admin@secops.local')
        self.admin.role = 'admin'
        self.sec_admin = User(id='u-secadmin', name='Sec Admin', email='secadmin@secops.local')
        self.sec_admin.role = 'sec_admin'
        self.plain_user = User(id='u-plain', name='Plain User', email='plain@secops.local')
        self.plain_user.role = 'user'

        self.db.session.add_all([self.admin, self.sec_admin, self.plain_user])
        self.db.session.commit()

        # Seed diverse audit log rows
        now = datetime(2026, 9, 24, 12, 0, 0, tzinfo=timezone.utc)
        self.seed_logs = [
            AuditLog(
                user_id=self.admin.id,
                user_name=self.admin.name,
                user_email=self.admin.email,
                user_role=self.admin.role,
                actor_type='human',
                action='role_change',
                target_type='user',
                target_id='u-plain',
                detail='Changed role of plain user',
                timestamp=now - timedelta(days=5),
            ),
            AuditLog(
                user_id=None,
                user_name='CI Deployer',
                user_email='',
                user_role='api_token',
                actor_type='api_token',
                api_token_id=42,
                api_token_prefix='secops_ci',
                action='api_import_scan',
                target_type='test_import',
                target_id='1001',
                detail='Imported Trivy container scan',
                timestamp=now - timedelta(days=2),
            ),
            AuditLog(
                user_id=None,
                user_name='auto-ra-worker',
                user_email='system@secops.local',
                user_role='system',
                actor_type='system',
                action='risk_accepted',
                target_type='finding',
                target_id='500',
                detail='=1+1 Automated risk acceptance rule applied',  # formula injection attempt
                timestamp=now - timedelta(days=1),
            ),
            AuditLog(
                user_id=self.sec_admin.id,
                user_name=self.sec_admin.name,
                user_email=self.sec_admin.email,
                user_role=self.sec_admin.role,
                actor_type='human',
                action='review_case_resolved',
                target_type='review_case',
                target_id='77',
                detail='@cmd Resolved false positive finding',  # formula injection attempt
                timestamp=now,
            ),
        ]
        self.db.session.add_all(self.seed_logs)
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_filter_by_actor_type(self):
        from services.audit_log_service import build_audit_query
        q_token = build_audit_query(self.db.session, {'actor_type': 'api_token'}).all()
        self.assertEqual(len(q_token), 1)
        self.assertEqual(q_token[0].api_token_id, 42)

        q_human = build_audit_query(self.db.session, {'actor_type': 'human'}).all()
        self.assertEqual(len(q_human), 2)

    def test_filter_by_user_name_or_email(self):
        from services.audit_log_service import build_audit_query
        q1 = build_audit_query(self.db.session, {'user': 'admin@'}).all()
        self.assertEqual(len(q1), 2)  # admin and secadmin

        q2 = build_audit_query(self.db.session, {'user': 'Deployer'}).all()
        self.assertEqual(len(q2), 1)
        self.assertEqual(q2[0].action, 'api_import_scan')

    def test_filter_by_token(self):
        from services.audit_log_service import build_audit_query
        q_id = build_audit_query(self.db.session, {'token_id': 42}).all()
        self.assertEqual(len(q_id), 1)

        q_prefix = build_audit_query(self.db.session, {'token_query': 'secops_'}).all()
        self.assertEqual(len(q_prefix), 1)

    def test_filter_by_date_range(self):
        from services.audit_log_service import build_audit_query
        # 5 days ago was 2026-09-19
        q = build_audit_query(self.db.session, {
            'date_from': '2026-09-22',
            'date_to': '2026-09-24',
        }).all()
        # Should include days 2, 1, and 0 (3 items)
        self.assertEqual(len(q), 3)

    def test_filter_by_target_and_action(self):
        from services.audit_log_service import build_audit_query
        q = build_audit_query(self.db.session, {
            'action': 'risk_accepted',
            'target_type': 'finding',
            'target_id': '500',
        }).all()
        self.assertEqual(len(q), 1)
        self.assertEqual(q[0].actor_type, 'system')

    def test_filter_by_detail_search(self):
        from services.audit_log_service import build_audit_query
        q = build_audit_query(self.db.session, {'q': 'container scan'}).all()
        self.assertEqual(len(q), 1)
        self.assertEqual(q[0].action, 'api_import_scan')

    def test_deterministic_sorting(self):
        from services.audit_log_service import build_audit_query
        q = build_audit_query(self.db.session, {}).all()
        # Newer timestamps first
        self.assertTrue(q[0].timestamp >= q[1].timestamp >= q[2].timestamp >= q[3].timestamp)

    def test_export_endpoint_access_control(self):
        # Anonymous -> redirect to login
        res_anon = self.client.get('/config/audit/export')
        self.assertIn(res_anon.status_code, (302, 401))

        # Plain user -> denied (302 redirect or 403)
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.plain_user.id
            sess['_fresh'] = True
        res_plain = self.client.get('/config/audit/export')
        self.assertEqual(res_plain.status_code, 302)

    def test_export_csv_formula_injection_and_audit(self):
        # Login as sec_admin
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.sec_admin.id
            sess['_fresh'] = True

        res = self.client.get('/config/audit/export?action=risk_accepted')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.content_type, 'text/csv; charset=utf-8')
        self.assertIn('attachment; filename="audit_log_', res.headers.get('Content-Disposition', ''))

        csv_text = res.data.decode('utf-8')
        reader = list(csv.reader(io.StringIO(csv_text)))
        self.assertGreaterEqual(len(reader), 2)  # Header + at least 1 row

        header = reader[0]
        self.assertEqual(header[0], 'Event ID')
        self.assertEqual(header[2], 'Actor Type')
        self.assertEqual(header[8], 'Action')
        self.assertEqual(header[12], 'Detail')

        # Check formula injection escaping: detail began with "=1+1" -> must be "'=1+1"
        row1 = reader[1]
        detail_cell = row1[12]
        self.assertTrue(detail_cell.startswith("'="), f"Formula injection must be sanitized, got: {detail_cell}")

        # Verify export was itself audited
        export_audit = self.db.session.query(self.AuditLog).filter_by(action='audit_export').first()
        self.assertIsNotNone(export_audit, "Audit export must produce an audit_export record")
        self.assertIn('Exported 1 audit records', export_audit.detail)
        self.assertIn('action=risk_accepted', export_audit.detail)

    def _login(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.sec_admin.id
            sess['_fresh'] = True

    def _hierarchy(self, name):
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
        project = NativeProject(name=name)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(product_id=project.id, name='Production', type='ci_cd')
        self.db.session.add(env)
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, title='scanner')
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title='x', severity='High')
        self.db.session.add(finding)
        self.db.session.flush()
        return project, env, finding

    def _row(self, target_type, target_id, action='bulk_action', **kw):
        row = self.AuditLog(user_name='n', user_email='e', user_role='admin', actor_type='human',
                            action=action, target_type=target_type, target_id=str(target_id),
                            detail='d', **kw)
        self.db.session.add(row)
        return row

    def test_filter_by_project_and_environment(self):
        """R7: an event is found through the project/environment its target belongs to."""
        from services.audit_log_service import build_audit_query
        project, env, finding = self._hierarchy('contoso-anomaly-engine')
        other_project, other_env, other_finding = self._hierarchy('billing-api')
        on_finding = self._row('finding', finding.id)
        on_project = self._row('product', project.id)
        on_stream = self._row('scan_stream', f'env:{env.id}')
        self._row('finding', other_finding.id)
        self._row('settings', 'SIEM_HOST')
        self.db.session.commit()

        by_id = {r.id for r in build_audit_query(self.db.session, {'project': str(project.id)})}
        by_name = {r.id for r in build_audit_query(self.db.session, {'project': 'anomaly'})}
        by_env = {r.id for r in build_audit_query(self.db.session, {'environment_id': env.id})}

        self.assertEqual(by_id, {on_finding.id, on_project.id, on_stream.id})
        self.assertEqual(by_name, by_id)
        self.assertEqual(by_env, {on_finding.id, on_stream.id})
        self.assertEqual(build_audit_query(self.db.session, {'project': 'no-such-project'}).all(), [])

    def test_a_key_is_found_by_its_name(self):
        from models.dashboard import ApiToken
        from services.audit_log_service import build_audit_query
        token = ApiToken(name='gitlab-ci-importer', token_hash='h' * 64, token_prefix='secops_ci')
        self.db.session.add(token)
        self.db.session.flush()
        row = self._row('test_import', 9, action='api_import_scan', api_token_id=token.id)
        self.db.session.commit()

        found = build_audit_query(self.db.session, {'token_query': 'gitlab-ci'}).all()

        self.assertEqual([r.id for r in found], [row.id])

    def test_a_bad_date_is_an_error_not_a_dropped_filter(self):
        """R8: the export used to ignore it and return the whole history."""
        from services.audit_log_service import read_audit_filters
        self.assertEqual(read_audit_filters({'date_from': '2026-13-01'})[1],
                         ['From date is not a date (YYYY-MM-DD): 2026-13-01'])
        self.assertEqual(read_audit_filters({'date_from': '2026-09-24', 'date_to': '2026-09-01'})[1],
                         ['From date is after To date.'])
        self._login()

        export = self.client.get('/config/audit/export?date_from=2026-13-01')
        page = self.client.get('/config/audit?date_from=2026-13-01')

        self.assertEqual(export.status_code, 400)
        self.assertIsNone(self.db.session.query(self.AuditLog).filter_by(action='audit_export').first())
        self.assertEqual(page.status_code, 200)
        self.assertIn('No Audit Entries', page.data.decode('utf-8'))

    def test_a_truncated_export_says_so(self):
        """R10: a cut-off file must not pass for a complete one."""
        self._login()
        with patch('routes.config.AUDIT_EXPORT_MAX_ROWS', 2):
            res = self.client.get('/config/audit/export')

        rows = list(csv.reader(io.StringIO(res.data.decode('utf-8'))))
        self.assertEqual(len(rows), 3)   # header + 2
        self.assertEqual(res.headers['X-Audit-Export-Truncated'], 'true')
        self.assertIn('_TRUNCATED.csv', res.headers['Content-Disposition'])
        export_audit = self.db.session.query(self.AuditLog).filter_by(action='audit_export').one()
        self.assertIn('TRUNCATED', export_audit.detail)
        self.assertEqual(export_audit.actor_type, 'human')

    @staticmethod
    def _old_export_body(rows):
        """The CSV builder this export used before it streamed (all rows in one StringIO); the oracle."""
        from utils.csv_safe import safe_cell as _sanitize
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(['Event ID', 'Timestamp (UTC)', 'Actor Type', 'Actor Name', 'Actor Email', 'Actor Role',
                         'API Token ID', 'API Token Prefix', 'Action', 'Target Type', 'Target ID', 'IP Address',
                         'Detail'])
        for row in rows:
            writer.writerow([
                row.id,
                row.timestamp.isoformat() if row.timestamp else '',
                _sanitize(row.actor_type), _sanitize(row.user_name), _sanitize(row.user_email),
                _sanitize(row.user_role), row.api_token_id or '', _sanitize(row.api_token_prefix),
                _sanitize(row.action), _sanitize(row.target_type), _sanitize(row.target_id),
                _sanitize(row.ip_address), _sanitize(row.detail),
            ])
        return output.getvalue()

    def _small_fixture(self):
        """Three rows of their own: a formula-looking cell, a newline and quotes in `detail`, a non-ASCII name."""
        self.db.session.query(self.AuditLog).delete()
        base = datetime(2026, 9, 30, 12, 0, 0)
        for offset, (name, detail) in enumerate([
                ('Ayşe', '=HYPERLINK("http://x","y")'),
                ('plain', 'first line\nsecond line, with "quotes"'),
                ('-dash', 'ordinary')]):
            row = self._row('finding', offset, timestamp=base - timedelta(hours=offset))
            row.user_name = name
            row.detail = detail
        self.db.session.commit()

    def test_the_export_streams_the_bytes_the_old_builder_produced(self):
        self._small_fixture()
        self._login()
        from services.audit_log_service import build_audit_query
        expected = self._old_export_body(build_audit_query(self.db.session, {}).all())

        res = self.client.get('/config/audit/export')

        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.is_streamed)
        self.assertEqual(res.data.decode('utf-8'), expected)
        body = res.data.decode('utf-8')
        self.assertIn("'=HYPERLINK", body)
        self.assertIn("'-dash", body)
        self.assertIn('first line\nsecond line', body)
        self.assertEqual(res.headers['X-Audit-Export-Rows'], '3')
        self.assertEqual(res.headers['X-Audit-Export-Truncated'], 'false')
        self.assertEqual(len(list(csv.reader(io.StringIO(body)))), 4)
        # The file is the log as it stood before the request: its own audit row is not in it.
        self.assertNotIn('audit_export', body)
        self.assertEqual(self.db.session.query(self.AuditLog).filter_by(action='audit_export').count(), 1)

    def test_a_truncated_export_streams_exactly_the_cap(self):
        self._small_fixture()
        self._login()
        from services.audit_log_service import build_audit_query
        newest_two = build_audit_query(self.db.session, {}).limit(2).all()
        expected = self._old_export_body(newest_two)

        with patch('routes.config.AUDIT_EXPORT_MAX_ROWS', 2):
            res = self.client.get('/config/audit/export')

        self.assertTrue(res.is_streamed)
        self.assertEqual(res.headers['X-Audit-Export-Truncated'], 'true')
        self.assertEqual(res.headers['X-Audit-Export-Rows'], '2')
        self.assertIn('_TRUNCATED.csv', res.headers['Content-Disposition'])
        body = res.data.decode('utf-8')
        self.assertEqual(body, expected)
        self.assertEqual(len(list(csv.reader(io.StringIO(body)))), 3)   # header + 2
        export_audit = self.db.session.query(self.AuditLog).filter_by(action='audit_export').one()
        self.assertIn('Exported 2 audit records TRUNCATED', export_audit.detail)

    def test_pagination_links_keep_filter_values_intact(self):
        """A search containing '&' used to be cut at it on the next page."""
        for _ in range(101):
            self._row('settings', 'X')
        self.db.session.commit()
        self._login()

        html = self.client.get('/config/audit?q=d%26x&target_type=settings').data.decode('utf-8')
        self.assertIn('q=d%26x', html)

    def test_ai_review_agree_filter_warns_about_historical_rows(self):
        self._login()
        html = self.client.get('/config/audit?action=ai_review_agree').data.decode('utf-8')
        self.assertIn('include flagged verdicts', html)

    def test_audit_log_html_view_renders_filters_and_export_button(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.sec_admin.id
            sess['_fresh'] = True

        res = self.client.get('/config/audit?actor_type=human')
        self.assertEqual(res.status_code, 200)
        html = res.data.decode('utf-8')
        self.assertIn('Export CSV', html)
        self.assertIn('name="actor_type"', html)
        self.assertIn('name="date_from"', html)
        self.assertIn('name="token_query"', html)
        self.assertIn('name="q"', html)
        self.assertIn('name="project"', html)
        self.assertIn('name="environment_id"', html)


if __name__ == '__main__':
    unittest.main()
