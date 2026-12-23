import unittest
from datetime import datetime, timezone, date
from app import create_app
from models import db, User, AIReview
from models.native import NativeProduct, NativeProject, NativeEngagement, NativeEnvironment, NativeTest, NativeFinding
from services.analytics import get_ai_review_stats

class TestAIReviewFeedback(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()

        # Ensure migration 053 fields exist
        from services.migration_service import _migrate_053_add_ai_review_feedback_fields
        _migrate_053_add_ai_review_feedback_fields(self.app)

        # Ensure clean state for test user IDs
        User.query.filter(User.id.in_(["admin_aifb", "dev_aifb"])).delete(synchronize_session=False)
        db.session.commit()

        self.admin = User(id="admin_aifb", name="Admin User", email="admin_aifb@test.com")
        self.admin.role = "admin"
        self.dev_user = User(id="dev_aifb", name="Dev User", email="dev_aifb@test.com")
        self.dev_user.role = "user"
        db.session.add_all([self.admin, self.dev_user])
        db.session.commit()

        self.finding = self.seed_finding()

    def tearDown(self):
        try:
            if hasattr(self, 'finding') and self.finding:
                AIReview.query.filter_by(finding_id=self.finding.id).delete()
                NativeFinding.query.filter_by(id=self.finding.id).delete()
            User.query.filter(User.id.in_(["admin_aifb", "dev_aifb"])).delete(synchronize_session=False)
            db.session.commit()
        except Exception:
            db.session.rollback()
        db.session.remove()
        self.ctx.pop()

    def seed_finding(self):
        ptype = NativeProduct.query.filter_by(name="Web-AIFB").first()
        if not ptype:
            ptype = NativeProduct(name="Web-AIFB")
            db.session.add(ptype)
            db.session.flush()

        product = NativeProject.query.filter_by(name="Pay App AIFB").first()
        if not product:
            product = NativeProject(name="Pay App AIFB", prod_type_id=ptype.id)
            db.session.add(product)
            db.session.flush()

        project = NativeEngagement.query.filter_by(name="pay-app-aifb", product_id=product.id).first()
        if not project:
            project = NativeEngagement(product_id=product.id, name="pay-app-aifb")
            db.session.add(project)
            db.session.flush()

        # One environment per name in a project (migration 183's unique index): the class shares this one.
        env = NativeEnvironment.query.filter_by(product_id=product.id, name="prod").first()
        if not env:
            env = NativeEnvironment(project_id=project.id, product_id=product.id, name="prod", type="ci_cd")
            db.session.add(env)
            db.session.flush()

        test = NativeTest(environment_id=env.id, scan_date=date.today())
        db.session.add(test)
        db.session.flush()

        finding = NativeFinding(
            test_id=test.id,
            title="SQL Injection in login",
            severity="Critical",
            active=True,
            date=date.today()
        )
        db.session.add(finding)
        db.session.commit()

        from models.native import NativeProjectMember
        for u, r in [(self.admin, 'admin'), (self.dev_user, 'developer')]:
            mem = NativeProjectMember.query.filter_by(product_id=product.id, user_id=u.id).first()
            if not mem:
                db.session.add(NativeProjectMember(product_id=product.id, user_id=u.id, access_level=r))
        db.session.commit()

        return finding

    def login_as(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    def test_assess_ai_review_role_and_overwrite(self):
        from unittest.mock import patch, MagicMock
        # Create an AI review record
        review = AIReview(
            finding_id=self.finding.id,
            status_type='false_p',
            user_email="secadmin@test.com",
            verdict='flagged',
            reasoning="Looks like synthetic test file."
        )
        db.session.add(review)
        db.session.commit()

        # Non-admin attempt -> blocked (302 redirect with error flash)
        dev_mock = MagicMock()
        dev_mock.id = "dev_aifb"
        dev_mock.email = "dev_aifb@test.com"
        dev_mock.name = "AI Feedback Developer"
        dev_mock.role = "user"
        dev_mock.is_authenticated = True

        with patch('flask_login.utils._get_user', return_value=dev_mock):
            res_dev = self.client.post(f'/finding/{self.finding.id}/ai-review/assess', data={
                'review_id': review.id,
                'human_assessment': 'correct'
            }, follow_redirects=True)
            self.assertIn(b"You do not have permission to assess AI reviews", res_dev.data)

        # Admin assessment -> correct
        admin_mock = MagicMock()
        admin_mock.id = "admin_aifb"
        admin_mock.email = "admin_aifb@test.com"
        admin_mock.name = "AI Feedback Admin"
        admin_mock.role = "admin"
        admin_mock.is_authenticated = True

        with patch('flask_login.utils._get_user', return_value=admin_mock):
            res_admin = self.client.post(f'/finding/{self.finding.id}/ai-review/assess', data={
                'review_id': review.id,
                'human_assessment': 'correct',
                'assessment_note': 'Confirmed FP in test fixture'
            }, follow_redirects=True)
            self.assertEqual(res_admin.status_code, 200)

        record = db.session.get(AIReview, review.id)
        self.assertEqual(record.human_assessment, 'correct')
        self.assertEqual(record.assessed_by_email, 'admin_aifb@test.com')
        self.assertEqual(record.assessment_note, 'Confirmed FP in test fixture')

        # Overwrite assessment -> incorrect
        with patch('flask_login.utils._get_user', return_value=admin_mock):
            res_overwrite = self.client.post(f'/finding/{self.finding.id}/ai-review/assess', data={
                'review_id': review.id,
                'human_assessment': 'incorrect',
                'assessment_note': 'Re-evaluated: vulnerable path is reachable'
            }, follow_redirects=True)
            self.assertEqual(res_overwrite.status_code, 200)

        record_updated = db.session.get(AIReview, review.id)
        self.assertEqual(record_updated.human_assessment, 'incorrect')
        self.assertEqual(record_updated.assessment_note, 'Re-evaluated: vulnerable path is reachable')

    def test_precision_math_and_implicit_assessment(self):
        # 1. Explicitly assessed correct 'confirmed'
        r1 = AIReview(finding_id=self.finding.id, status_type='false_p', user_email="a@test.com",
                      verdict='confirmed', human_assessment='correct')
        # 2. Unassessed, and NOT auto-derivable: reverted=True is intentionally not
        # used as an implicit "incorrect" signal — per _handle_verdict(), it's set
        # whenever a non-admin's flagged verdict is executed as designed, which is
        # the normal, correct outcome, not a human judging the AI wrong. This must
        # stay unassessed rather than being mislabeled.
        r2 = AIReview(finding_id=self.finding.id, status_type='false_p', user_email="a@test.com",
                      verdict='confirmed', reverted=True)
        # 3. Inferred FP outcome (reported separately, never promoted to a
        # human assessment or precision denominator)
        self.finding.false_p = True
        db.session.commit()
        r3 = AIReview(finding_id=self.finding.id, status_type='false_p', user_email="a@test.com",
                      verdict='flagged')

        db.session.add_all([r1, r2, r3])
        db.session.commit()

        stats = get_ai_review_stats(days=90)
        self.assertEqual(stats['total'], 3)
        self.assertEqual(stats['assessed_count'], 1)
        self.assertEqual(stats['assessed_correct'], 1)  # r1 (explicit) only
        self.assertEqual(stats['assessed_incorrect'], 0)  # nothing safely auto-derivable as incorrect
        self.assertEqual(stats['precision_overall'], 100.0)
        self.assertEqual(stats['inferred_fp_count'], 1)  # r3, separate from precision
        self.assertEqual(stats['unassessed_last_7d_count'], 2)  # r2 + inferred r3

if __name__ == '__main__':
    unittest.main()
