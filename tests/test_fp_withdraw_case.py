"""Withdrawing a false positive closes its open re-review case, in the same transaction.

A withdrawn (retired) bundle is a decision nobody holds any more. Its `fp_review_due` case, under the current key
`fp:<bundle>:<date>` or the legacy date-only key, stayed open in the review queue with nothing left to re-review. Both
withdrawal paths (`delete_false_positive_bundle` and un-marking the finding) now dismiss those cases through
`resolve_case`, which stages its audit row in the caller's transaction and lets a failure propagate.

PostgreSQL only.
"""
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support

PERSON = 'fpw-person'


class FalsePositiveWithdrawClosesCaseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)

    def setUp(self):
        from models import User, db
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            for table in ('n_review_case', 'n_false_positive_finding', 'n_false_positive'):
                conn.execute(text(f'DELETE FROM {table}'))
        name = self._testMethodName
        portfolio = NativeProduct(name=f'fpw-{name}')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name=f'fpw-project-{name}', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=project.id)
        tool = NativeScanTool(name=f'fpw-tool-{name}')
        db.session.add_all([env, tool])
        db.session.flush()
        self.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today(),
                               commit_hash='0f1e2d3c4b5a')
        db.session.add(self.test)
        if db.session.get(User, PERSON) is None:
            person = User(id=PERSON, name='Reviewer', email='fpw-reviewer@example.test')
            person.role = 'admin'
            db.session.add(person)
        db.session.commit()
        self.due = date.today() + timedelta(days=14)

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers ------------------------------------------------------------------------------------------------------

    def finding(self, n=0):
        from models.native import NativeFinding
        row = NativeFinding(test_id=self.test.id, title=f'Finding {n}', severity='High', date=date.today(),
                            active=True, false_p=False, duplicate=False, out_of_scope=False,
                            risk_accepted=False, risk_level='medium', file_path='app/db.py', line=n + 1)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def person(self):
        from models import User
        from utils.audit import human_actor
        return human_actor(self.db.session.get(User, PERSON))

    def mark(self, finding, review_date=None):
        """A person marks the finding false positive with a review date (opens the re-review case)."""
        from services.false_positive_service import mark_false_positive
        person = self.person()
        bundle = mark_false_positive(finding.id, actor=person, actor_email=person.email, actor_name=person.name,
                                     justification='Only reached with a constant.', fp_name='A person said so',
                                     review_date=review_date or self.due, commit=False)
        self.assertIsNotNone(bundle)
        bundle_id = bundle.id
        self.db.session.commit()
        return bundle_id

    def cases(self, finding):
        from models.native import NativeReviewCase
        from services.review_case_service import TYPE_FP_REVIEW_DUE
        self.db.session.expire_all()
        return (self.db.session.query(NativeReviewCase)
                .filter(NativeReviewCase.finding_id == finding.id,
                        NativeReviewCase.case_type == TYPE_FP_REVIEW_DUE)
                .order_by(NativeReviewCase.id).all())

    def only_case(self, finding):
        rows = self.cases(finding)
        self.assertEqual(len(rows), 1, [r.case_key for r in rows])
        return rows[0]

    def to_legacy_key(self, finding):
        ref = self.due.isoformat()
        with self.db.engine.begin() as conn:
            conn.execute(text('UPDATE n_review_case SET source_ref = :ref, case_key = :key WHERE finding_id = :f'),
                         {'ref': ref, 'key': f'fp_review_due:{finding.id}:{ref}', 'f': finding.id})

    def withdraw(self, bundle_id):
        from services.finding_state_service import delete_false_positive_bundle
        person = self.person()
        return delete_false_positive_bundle(self.db.session, bundle_id, actor=person, actor_email=person.email,
                                            actor_name=person.name, reason='Taken back.')

    def bundle(self, bundle_id):
        from models.native import NativeFalsePositive
        self.db.session.expire_all()
        return self.db.session.get(NativeFalsePositive, bundle_id)

    def audit_actions(self, action):
        from models.dashboard import AuditLog
        return self.db.session.query(AuditLog).filter(AuditLog.action == action).count()

    def assertDismissed(self, case):
        self.assertEqual(case.status, 'dismissed')
        self.assertIn('Decision withdrawn', case.resolution)
        self.assertIsNotNone(case.resolved_at)

    # -- tests --------------------------------------------------------------------------------------------------------

    def test_withdrawing_the_bundle_dismisses_its_open_case(self):
        finding = self.finding()
        bundle_id = self.mark(finding)
        case = self.only_case(finding)
        self.assertTrue(case.source_ref.startswith(f'fp:{bundle_id}:'))
        self.assertEqual(case.status, 'open')
        self.assertTrue(finding.under_review)
        before = self.audit_actions('review_case_resolved')
        retired_before = self.audit_actions('retire_bundle')

        ok, message = self.withdraw(bundle_id)

        self.assertTrue(ok, message)
        self.assertIsNotNone(self.bundle(bundle_id).retired_at)
        self.assertDismissed(self.only_case(finding))
        self.assertFalse(self.db.session.get(type(finding), finding.id).under_review,
                         'the finding is no longer under review')
        self.assertEqual(self.audit_actions('review_case_resolved'), before + 1, 'the closure is audited')
        self.assertEqual(self.audit_actions('retire_bundle'), retired_before + 1)

    def test_a_case_under_the_legacy_date_only_key_is_dismissed_too(self):
        finding = self.finding()
        bundle_id = self.mark(finding)
        self.to_legacy_key(finding)
        case = self.only_case(finding)
        self.assertEqual(case.source_ref, self.due.isoformat())
        self.assertEqual(case.status, 'open')

        ok, message = self.withdraw(bundle_id)

        self.assertTrue(ok, message)
        self.assertDismissed(self.only_case(finding))

    def test_a_legacy_case_survives_while_another_decision_in_force_covers_the_finding_with_that_date(self):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        finding = self.finding()
        bundle_id = self.mark(finding)
        self.to_legacy_key(finding)
        other = NativeFalsePositive(name='Second decision', justification='j', review_date=self.due)
        self.db.session.add(other)
        self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=other.id, finding_id=finding.id))
        self.db.session.commit()

        ok, message = self.withdraw(bundle_id)

        self.assertTrue(ok, message)
        self.assertEqual(self.only_case(finding).status, 'open', 'the date-only key may belong to the other bundle')

    def test_unmarking_the_finding_withdraws_the_bundle_and_dismisses_its_case(self):
        from services.finding_state_service import transition_finding_status
        finding = self.finding()
        bundle_id = self.mark(finding)
        self.assertEqual(self.only_case(finding).status, 'open')

        ok, message = transition_finding_status(self.db.session, finding.id, 'false_p', False,
                                                actor=self.person(), reason='Not a false positive after all.')

        self.assertTrue(ok, message)
        self.assertIsNotNone(self.bundle(bundle_id).retired_at)
        self.assertDismissed(self.only_case(finding))

    def test_the_bulk_reopen_dismisses_the_cases_of_every_bundle_it_retires(self):
        from services.false_positive_service import reopen_false_positive_bulk
        first, second, untouched = self.finding(1), self.finding(2), self.finding(3)
        first_bundle = self.mark(first)
        self.mark(second)
        self.mark(untouched)
        self.to_legacy_key(second)
        person = self.person()

        opened = reopen_false_positive_bulk(self.db.session, [first.id, second.id], actor=person,
                                            actor_email=person.email, actor_name=person.name, reason='Taken back.')
        self.db.session.commit()

        self.assertEqual(set(opened), {first.id, second.id})
        self.assertIsNotNone(self.bundle(first_bundle).retired_at)
        self.assertDismissed(self.only_case(first))
        self.assertDismissed(self.only_case(second))
        self.assertEqual(self.only_case(untouched).status, 'open')

    def test_a_resolved_case_is_not_changed(self):
        from services.review_case_service import resolve_case
        finding = self.finding()
        bundle_id = self.mark(finding)
        case = self.only_case(finding)
        resolve_case(self.db.session, case.id, resolution='Looked again, still a false positive.',
                     actor=self.person(), commit=True)
        before = self.audit_actions('review_case_resolved')

        ok, message = self.withdraw(bundle_id)

        self.assertTrue(ok, message)
        case = self.only_case(finding)
        self.assertEqual(case.status, 'resolved')
        self.assertEqual(case.resolution, 'Looked again, still a false positive.')
        self.assertEqual(self.audit_actions('review_case_resolved'), before)

    def test_another_findings_case_is_not_touched(self):
        first, second = self.finding(1), self.finding(2)
        bundle_id = self.mark(first)
        self.mark(second)
        self.assertEqual(self.only_case(second).status, 'open')

        ok, message = self.withdraw(bundle_id)

        self.assertTrue(ok, message)
        self.assertDismissed(self.only_case(first))
        self.assertEqual(self.only_case(second).status, 'open')
        self.assertTrue(self.db.session.get(type(second), second.id).under_review)

    def test_a_failed_withdrawal_leaves_the_case_open(self):
        finding = self.finding()
        bundle_id = self.mark(finding)

        # The withdrawal's own audit row fails after the case was dismissed in the session.
        with patch('services.finding_state_service.build_audit_entry', side_effect=RuntimeError('audit down')):
            with self.assertRaises(RuntimeError):
                self.withdraw(bundle_id)
        self.db.session.rollback()

        self.assertIsNone(self.bundle(bundle_id).retired_at)
        self.assertEqual(self.only_case(finding).status, 'open')

    def test_a_failed_case_audit_fails_the_withdrawal(self):
        finding = self.finding()
        bundle_id = self.mark(finding)

        with patch('utils.audit.log_action', side_effect=RuntimeError('audit down')):
            with self.assertRaises(RuntimeError):
                self.withdraw(bundle_id)
        self.db.session.rollback()

        self.assertIsNone(self.bundle(bundle_id).retired_at, 'the decision is not withdrawn without its audit row')
        self.assertEqual(self.only_case(finding).status, 'open')


if __name__ == '__main__':
    unittest.main()
