"""AUDIT-02 — readable, safe audit details with bounded linked context."""
import os
import sys
import unittest
from datetime import datetime, timezone


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support
from tests import sql_counter


class AuditDetailViewTestCase(unittest.TestCase):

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
        self.admin = User(id='audit-admin', name='Audit Admin', email='audit-admin@example.com')
        self.admin.role = 'admin'
        self.user = User(id='audit-user', name='Audit User', email='audit-user@example.com')
        self.user.role = 'user'
        self.db.session.add_all([self.admin, self.user])
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as session:
            session['_user_id'] = str(user.id)
            session['_fresh'] = True

    def _case(self, *, case_key='audit-detail:1'):
        from models.native import (
            NativeEnvironment, NativeFinding, NativeProject, NativeReviewCase, NativeTest,
        )
        project = NativeProject(name=f'audit-project-{case_key}')
        self.db.session.add(project)
        self.db.session.flush()
        environment = NativeEnvironment(
            product_id=project.id, name='Production', type='ci_cd')
        self.db.session.add(environment)
        self.db.session.flush()
        test = NativeTest(environment_id=environment.id, title='Audit scanner')
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(
            test_id=test.id, title='Unsafe interpolation probe', severity='High')
        self.db.session.add(finding)
        self.db.session.flush()
        case = NativeReviewCase(
            finding_id=finding.id, product_id=project.id,
            case_type='ai_needs_review', case_key=case_key,
            reason='Needs a person', status='resolved',
            resolution='Reviewed against source evidence.', source_ref='review:42')
        self.db.session.add(case)
        self.db.session.commit()
        return case, finding, environment, project

    def _audit(self, *, target_id, detail, action='review_case_resolved'):
        from models.dashboard import AuditLog
        row = AuditLog(
            user_id=self.admin.id,
            user_name=self.admin.name,
            user_email=self.admin.email,
            user_role=self.admin.role,
            actor_type='human',
            action=action,
            target_type='review_case',
            target_id=str(target_id),
            detail=detail,
            ip_address='192.0.2.10',
            timestamp=datetime(2026, 9, 24, 1, 2, 3, tzinfo=timezone.utc),
        )
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def test_full_multiline_detail_and_linked_context_render_safely(self):
        case, finding, environment, project = self._case()
        detail = "first line\nsecond line\n" + ('x' * 90) + "<script>alert('x')</script>"
        row = self._audit(target_id=case.id, detail=detail)
        self._login(self.admin)

        response = self.client.get('/config/audit')
        body = response.data.decode()

        self.assertEqual(response.status_code, 200)
        self.assertIn(f'data-audit-detail-template="audit-detail-{row.id}"', body)
        self.assertIn('first line\nsecond line', body)
        self.assertIn('&lt;script&gt;alert', body)
        self.assertNotIn("<script>alert('x')</script>", body)
        self.assertIn('TRT (UTC+03:00)', body)
        self.assertIn('192.0.2.10', body)
        self.assertIn('AI could not decide', body)
        self.assertIn('Reviewed against source evidence.', body)
        self.assertIn(f'/finding/{finding.id}', body)
        self.assertIn(f'/project/{project.id}', body)
        self.assertIn(f'environment_id={environment.id}', body)

    def test_missing_review_case_keeps_historical_target_without_a_broken_link(self):
        row = self._audit(target_id=999999, detail='case was later removed')
        self._login(self.admin)

        response = self.client.get('/config/audit')
        body = response.data.decode()

        self.assertEqual(response.status_code, 200)
        self.assertIn('Linked review case is no longer available.', body)
        self.assertIn('999999', body)
        self.assertNotIn('/review-queue/999999', body)
        self.assertIn(f'audit-detail-{row.id}', body)

    def test_plain_user_cannot_open_the_audit_list_or_its_details(self):
        case, _finding, _environment, _project = self._case()
        self._audit(target_id=case.id, detail='restricted detail marker')
        self._login(self.user)

        response = self.client.get('/config/audit', follow_redirects=False)

        self.assertEqual(response.status_code, 302)
        self.assertNotIn(b'restricted detail marker', response.data)

    def test_modal_markup_is_keyboard_and_mobile_usable(self):
        case, _finding, _environment, _project = self._case()
        row = self._audit(target_id=case.id, detail='accessible detail')
        self._login(self.admin)

        body = self.client.get('/config/audit').data.decode()

        self.assertIn('class="modal fade" id="auditDetailModal" tabindex="-1"', body)
        self.assertIn('modal-dialog-scrollable', body)
        self.assertIn('aria-labelledby="auditDetailModalTitle"', body)
        self.assertIn(f'aria-label="View full details for audit event {row.id}"', body)
        self.assertIn('aria-label="Close audit event details"', body)
        self.assertIn('data-audit-detail-modal-title', body)

    def test_review_case_context_is_loaded_once_for_a_full_page(self):
        from models.dashboard import AuditLog
        from models.native import NativeReviewCase

        case, finding, _environment, project = self._case(case_key='audit-detail:bulk')
        rows = []
        for index in range(100):
            review_case = NativeReviewCase(
                finding_id=finding.id,
                product_id=project.id,
                case_type='ai_needs_review',
                case_key=f'audit-detail:bulk:{index}',
                reason='Needs a person',
                status='resolved',
                resolution=f'bulk resolution {index}',
            )
            self.db.session.add(review_case)
            self.db.session.flush()
            rows.append(AuditLog(
                user_id=self.admin.id,
                user_name=self.admin.name,
                user_email=self.admin.email,
                user_role=self.admin.role,
                actor_type='human',
                action='review_case_resolved',
                target_type='review_case',
                target_id=str(review_case.id),
                detail=f'bulk detail {index}',
            ))
        # The helper case itself is deliberately not audited; exactly 100 rows
        # fill one page and exercise 100 distinct relationship targets.
        self.db.session.add_all(rows)
        self.db.session.commit()
        self._login(self.admin)

        with sql_counter.statements(self.db.engine, kinds=('select',)) as statements:
            response = self.client.get('/config/audit')

        self.assertEqual(response.status_code, 200)
        context_queries = [sql for sql in statements if 'n_review_case' in sql]
        self.assertEqual(len(context_queries), 1, context_queries)
        self.assertEqual(response.data.count(b'data-audit-detail-template='), 100)


if __name__ == '__main__':
    unittest.main()
