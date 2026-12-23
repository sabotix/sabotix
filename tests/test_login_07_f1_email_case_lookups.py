"""LOGIN-07-F1: the lookups that decide who a person is in the app ignore the case of the e-mail, like LOGIN-07.

Rows are stored lower-case (`a.b@example.com`); the signed-in user's e-mail arrives as `A.B@Example.com`. Each aligned lookup still
finds the row. Where two rows differ only by case (impossible today), the lowest id is the person; LOGIN-07-F2 changed
the sign-in's pick (the exact e-mail first) and the trusted-role count (every twin must hold the role), see
tests/test_login_07_f2_f3.py.
"""
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_login_06_identity_relink import _Relink

STORED = "a.b@example.com"
SENT = "A.B@Example.com"


def _signed_in(email=SENT, role="user", uid="sub-1"):
    return SimpleNamespace(is_authenticated=True, role=role, email=email, id=uid, name="A B")


class _Lookups(_Relink):

    def app_user(self, email=STORED, username="a.b"):
        from models import db
        from models.native import NativeAppUser
        row = NativeAppUser(username=username, email=email, first_name="A", last_name="B")
        db.session.add(row)
        db.session.commit()
        return row


class NativeAppUserLookupTestCase(_Lookups):

    def test_shared_helper_ignores_case(self):
        from models import db
        from services.findings_service import find_native_user_by_email
        row = self.app_user()
        self.assertEqual(find_native_user_by_email(db.session, SENT).id, row.id)

    def test_case_only_duplicate_picks_the_lowest_id(self):
        from models import db
        from services.findings_service import find_native_user_by_email
        first = self.app_user(email=STORED, username="first")
        self.app_user(email=SENT, username="second")
        self.assertEqual(find_native_user_by_email(db.session, "a.B@example.COM").id, first.id)

    def test_note_author_may_edit_and_delete(self):
        from models import db
        from services.action_capability_service import ActionCapabilityService
        row = self.app_user()
        note = SimpleNamespace(author_id=row.id)
        user = _signed_in(uid="not-the-author-id")
        self.assertTrue(ActionCapabilityService.can_note_edit(db.session, user, note).allowed)
        self.assertTrue(ActionCapabilityService.can_note_delete(db.session, user, note).allowed)

    def test_another_person_may_not_edit_the_note(self):
        from models import db
        from services.action_capability_service import ActionCapabilityService
        row = self.app_user()
        self.app_user(email="someone.else@example.com", username="else")
        note = SimpleNamespace(author_id=row.id)
        user = _signed_in(email="Someone.Else@Example.com", uid="not-the-author-id")
        self.assertFalse(ActionCapabilityService.can_note_edit(db.session, user, note).allowed)

    def test_risk_approver_resolves_and_self_approval_is_blocked(self):
        from models import db
        from services.risk_approval_service import _resolve_user_native_id, is_eligible_approver
        row = self.app_user()
        approver = _signed_in(role="admin")
        self.assertEqual(_resolve_user_native_id(approver, session=db.session), row.id)
        ra = SimpleNamespace(created_by_id=row.id)
        eligible, reason = is_eligible_approver(approver, ra, session=db.session, product_ids=[])
        self.assertFalse(eligible)
        self.assertTrue(reason)

    def test_assignable_users_of_a_project_member(self):
        from models import db
        from models.native import NativeProduct, NativeProject, NativeProjectMember
        from routes.dashboard import _assignable_users
        self.user(uid="sub-1", email=SENT)
        product = NativeProduct(name="F1 Portfolio")
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name="f1-project", prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        db.session.add(NativeProjectMember(product_id=project.id, user_id="sub-1", access_level="developer"))
        db.session.commit()
        first = self.app_user(email=STORED, username="first")
        self.app_user(email="A.b@example.com", username="second")
        self.assertEqual([u.id for u in _assignable_users(db.session, [project.id])], [first.id])


class DashboardUserLookupTestCase(_Lookups):

    def test_finding_state_audit_user(self):
        from models import db
        from services.finding_state_service import _resolve_dashboard_user_id
        self.user(uid="sub-1", email=STORED)
        self.assertEqual(_resolve_dashboard_user_id(db.session, email=SENT), "sub-1")


class AssessedByTestCase(_Lookups):
    COHORT = {'prompt_version': 'p1', 'reason_code': 'r1', 'model_used': 'm1', 'evidence_quality': 'high'}

    def review(self, assessed_by, human="correct"):
        from models import db
        from models.dashboard import AIReview
        db.session.add(AIReview(
            finding_id=1, status_type='AUTO_TRIAGE', user_email='ai-bot@secops.local', verdict='flagged',
            assessment='false_positive', human_assessment=human, assessed_by_email=assessed_by,
            prompt_version='p1', reason_code='r1', model_used='m1', evidence_quality='high'))
        db.session.commit()

    def test_admin_assessment_counts_whatever_the_case(self):
        from models import db
        from services.ai_review_service import _auto_fp_cohort_verdict
        self.user(uid="sub-1", email=STORED, role="admin")
        self.review(SENT)
        self.review(STORED, human="incorrect")
        verdict = _auto_fp_cohort_verdict(db.session, self.COHORT, 0, 0)
        self.assertEqual((verdict['sample_count'], verdict['correct']), (2, 1))

    def test_overview_lists_the_cohort(self):
        from services.ai_review_service import get_auto_fp_gate_overview
        self.user(uid="sub-1", email=STORED, role="admin")
        self.review(SENT)
        overview = get_auto_fp_gate_overview(settings={})
        self.assertEqual([r['cohort'] for r in overview['cohorts']], [self.COHORT])

    def drop_lower_email_index(self):
        """LOGIN-07-F2: migration 219's index refuses case-only twins; these tests model a database from before it."""
        from sqlalchemy import text
        from models import db
        db.session.rollback()
        with db.engine.begin() as conn:
            conn.execute(text("DROP INDEX IF EXISTS uq_dashboard_user_email_lower"))

    def test_case_only_duplicate_counts_once_and_the_lowest_id_decides(self):
        from models import db
        from services.ai_review_service import _auto_fp_cohort_verdict
        self.drop_lower_email_index()
        self.user(uid="sub-1", email=STORED, role="admin")
        self.user(uid="sub-2", email=SENT, role="admin")
        self.review(SENT)
        self.assertEqual(_auto_fp_cohort_verdict(db.session, self.COHORT, 0, 0)['sample_count'], 1)

    def test_a_higher_id_duplicate_lends_no_role(self):
        from models import db
        from services.ai_review_service import _auto_fp_cohort_verdict
        self.drop_lower_email_index()
        self.user(uid="sub-1", email=STORED, role="user")
        self.user(uid="sub-2", email=SENT, role="admin")
        self.review(SENT)
        self.assertEqual(_auto_fp_cohort_verdict(db.session, self.COHORT, 0, 0)['sample_count'], 0)
