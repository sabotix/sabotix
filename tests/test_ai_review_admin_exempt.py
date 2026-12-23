"""AI-REVIEW-ADMIN-01 (owner decision 2026-10-24): an admin's decision is protected like a sec_admin's.

Production, 2026-10-24: an admin approved risk acceptance 2024 (finding 236792) and AI review reverted it 11 seconds
later, because only `approver.role == 'sec_admin'` was exempt. The decision of an `admin` or a `sec_admin` is now kept
when the AI flags it: the review still runs and writes its note, but never reverts.
"""
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support
from tests.test_ai_review_service import _make_hierarchy, _make_finding, _openrouter_response


class AdminExemptHelperTestCase(unittest.TestCase):

    def test_admin_and_sec_admin_are_protected_others_are_not(self):
        from services.ai_review_service import decision_is_revert_protected
        self.assertTrue(decision_is_revert_protected('admin'))
        self.assertTrue(decision_is_revert_protected('sec_admin'))
        for role in ('user', 'po', 'manager', 'viewer', '', None):
            self.assertFalse(decision_is_revert_protected(role), role)

    def test_every_human_decision_path_uses_the_helper(self):
        """No call site may decide the exemption from `role == 'sec_admin'` again."""
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for rel in ('routes/projects.py', 'services/risk_approval_service.py'):
            with open(os.path.join(root, rel)) as handle:
                lines = handle.read().splitlines()
            for number, line in enumerate(lines, 1):
                if 'is_sec_admin' in line and not line.lstrip().startswith('#'):
                    self.assertNotIn("== 'sec_admin'", line, f'{rel}:{number}')
        with open(os.path.join(root, 'routes/projects.py')) as handle:
            self.assertEqual(handle.read().count('decision_is_revert_protected(current_user.role)'), 4)


class AdminExemptReviewTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db, User
        from models.native import NativeAppUser, NativeProjectMember
        self.db = _db

        settings = self.app.config.get('SETTINGS_SERVICE')
        settings.set('OPENAI_API_KEY', 'fake-key-for-test')
        settings.set('AI_REVIEW_ENABLED', '1')

        self.gitlab_patch = patch.object(
            self.app.config['GITLAB_SERVICE'], 'get_file_content', return_value="print('hello')")
        self.gitlab_patch.start()
        self.dojo_patch = patch.object(
            self.app.config['DOJO_SERVICE'], 'resolve_gitlab_path', return_value='group/proj-a')
        self.dojo_patch.start()

        self.users = {}
        for uid, role in (('requester', 'user'), ('maint', 'user'), ('adm', 'admin'), ('secadm', 'sec_admin')):
            user = User(id=uid, name=uid.title(), email=f'{uid}@test.com')
            user.role = role
            self.db.session.add(user)
            self.users[uid] = user
        self.db.session.flush()
        for user in self.users.values():
            self.db.session.add(NativeAppUser(email=user.email, first_name=user.name, last_name='',
                                              username=user.id))
        self.db.session.commit()

        self.test = _make_hierarchy(self.db)
        from models.native import NativeEnvironment
        env = self.db.session.get(NativeEnvironment, self.test.environment_id)
        self.product_id = env.product_id
        self.db.session.add(NativeProjectMember(product_id=self.product_id, user_id='requester',
                                                access_level='developer'))
        self.db.session.add(NativeProjectMember(product_id=self.product_id, user_id='maint',
                                                access_level='maintainer'))
        self.db.session.commit()

        from services.findings_service import FindingsService
        self.dojo_service = FindingsService(self.db.session)

        import services.ai_review_service as module
        module._sweep_in_progress = False

    def tearDown(self):
        self.gitlab_patch.stop()
        self.dojo_patch.stop()
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers ---------------------------------------------------------------------------------------

    def _approve_with_flagged_review(self, approver_id):
        """The requester's RA is approved by `approver_id`; the review runs synchronously and flags it."""
        from services.risk_approval_service import create_pending_request, approve_request
        from services.ai_review_service import _perform_review
        finding = _make_finding(self.db, self.test.id)
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.users['requester'], self.dojo_service,
                                       [finding.id], name='RA', proof='accepted for now')
        self.assertIsNotNone(ra)
        passed = {}

        def run_synchronously(app, finding_id, status_type, user_email, user_name, user_note='',
                              is_sec_admin=False, decision_ref=None, **_kw):
            passed['is_sec_admin'] = is_sec_admin
            _perform_review(app, finding_id, status_type, user_email, user_name, user_note,
                            is_sec_admin, decision_ref=decision_ref)
            return 1

        with patch('services.ai_review_service.should_trigger_ai_review', return_value=True), \
             patch('services.ai_review_service.trigger_ai_review', side_effect=run_synchronously), \
             patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('flagged', 'Disagree.', flow='risk_accepted',
                                                     structured=True)):
            ok, reason = approve_request(self.db.session, ra.id, self.users[approver_id],
                                         self.dojo_service, app=self.app)
        self.assertTrue(ok, reason)
        self.db.session.expire_all()
        return finding, passed

    def _notes(self, finding_id):
        from models.native import NativeNote
        return [n.entry for n in self.db.session.query(NativeNote).filter_by(finding_id=finding_id).all()]

    def _review(self, finding_id):
        from models.dashboard import AIReview
        return (self.db.session.query(AIReview).filter_by(finding_id=finding_id)
                .order_by(AIReview.id.desc()).first())

    # -- risk acceptance approval -----------------------------------------------------------------------

    def test_admin_approval_flagged_by_ai_is_not_reverted(self):
        finding, passed = self._approve_with_flagged_review('adm')
        self.assertTrue(passed['is_sec_admin'])
        self.assertTrue(finding.risk_accepted)
        self.assertFalse(finding.active)
        review = self._review(finding.id)
        self.assertEqual(review.verdict, 'flagged')
        self.assertFalse(review.reverted)
        notes = [n for n in self._notes(finding.id) if 'Decision Flagged (Overridden)' in n]
        self.assertEqual(len(notes), 1)
        self.assertIn('administrator or Security Administrator', notes[0])

    def test_sec_admin_approval_flagged_by_ai_is_not_reverted(self):
        finding, passed = self._approve_with_flagged_review('secadm')
        self.assertTrue(passed['is_sec_admin'])
        self.assertTrue(finding.risk_accepted)
        self.assertFalse(self._review(finding.id).reverted)
        self.assertEqual(len([n for n in self._notes(finding.id) if 'Decision Flagged (Overridden)' in n]), 1)

    def test_maintainer_approval_flagged_by_ai_is_reverted_as_before(self):
        finding, passed = self._approve_with_flagged_review('maint')
        self.assertFalse(passed['is_sec_admin'])
        self.assertFalse(finding.risk_accepted)
        self.assertTrue(finding.active)
        self.assertTrue(self._review(finding.id).reverted)
        self.assertEqual(len([n for n in self._notes(finding.id) if 'Decision OVERTURNED' in n]), 1)

    # -- false positive decision ------------------------------------------------------------------------

    def _flagged_false_positive(self, role):
        from services.ai_review_service import _perform_review, decision_is_revert_protected
        finding = _make_finding(self.db, self.test.id)
        finding.false_p = True
        finding.active = False
        self.db.session.commit()
        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('flagged', 'Exploitable.', flow='false_p',
                                                     structured=True)), \
             patch('utils.async_sync.trigger_finding_sync'):
            _perform_review(self.app, finding.id, 'false_p', 'who@test.com', 'Who', 'not exploitable',
                            decision_is_revert_protected(role))
        self.db.session.expire_all()
        return finding

    def test_admin_false_positive_flagged_by_ai_is_kept(self):
        finding = self._flagged_false_positive('admin')
        self.assertTrue(finding.false_p)
        self.assertFalse(finding.active)
        self.assertFalse(self._review(finding.id).reverted)
        self.assertEqual(len([n for n in self._notes(finding.id) if 'Decision Flagged (Overridden)' in n]), 1)

    def test_sec_admin_false_positive_flagged_by_ai_is_kept(self):
        finding = self._flagged_false_positive('sec_admin')
        self.assertTrue(finding.false_p)
        self.assertFalse(self._review(finding.id).reverted)

    def test_developer_false_positive_flagged_by_ai_is_reverted_as_before(self):
        finding = self._flagged_false_positive('user')
        self.assertFalse(finding.false_p)
        self.assertTrue(finding.active)
        self.assertTrue(self._review(finding.id).reverted)
        self.assertEqual(len([n for n in self._notes(finding.id) if 'Decision OVERTURNED' in n]), 1)


if __name__ == '__main__':
    unittest.main()
