"""
tests/test_access_02_finding_deletion_dependents.py

Access 02 — deleting a finding has to sever what points at it.

The ORM cascade is thorough about everything it can see. Two classes of
reference sit outside it:

* `n_finding.duplicate_of_id` — a foreign key with no `ondelete` and no reverse
  collection, so nothing clears an incoming pointer. On PostgreSQL the delete
  raises and the whole transaction rolls back; on SQLite, where foreign keys are
  not enforced, the pointer is left dangling. Clearing only the pointer would be
  worse than either — a row still flagged `duplicate` with no original is
  excluded from the robust active set, so the finding leaves the risk picture
  without being resolved.

* Four dashboard tables reference findings by a plain integer with no foreign
  key: `finding_classification`, `issue_link`, `ai_review`, `ai_review_job`.
  Nothing blocks the delete and nothing cleans up after it. 7561 such orphan
  rows were already present on the dev database when this was written.

The FK half of this cannot be demonstrated on SQLite at all: with foreign keys
unenforced, the pre-fix code passes there too. That case lives in
`tests/test_access_02_postgresql.py`, and a green run of THIS file is not
evidence about it.

Isolated SQLite, no outbound I/O.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class DeletionDependentsTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db, User
        self.db = _db
        from models.native import (NativeProduct, NativeProject, NativeEngagement,
                                   NativeEnvironment, NativeScanTool, NativeTest,
                                   NativeAppUser)

        self.admin = User(id="a02admin", name="Admin", email="a02admin@test.com")
        self.admin.role = "admin"
        self.db.session.add(self.admin); self.db.session.flush()
        self.db.session.add(NativeAppUser(email=self.admin.email, first_name="Admin",
                                          last_name="", username=self.admin.id))

        portfolio = NativeProduct(name="Portfolio A02")
        self.db.session.add(portfolio); self.db.session.flush()
        self.product = NativeProject(name="a02-product", prod_type_id=portfolio.id)
        self.other_product = NativeProject(name="a02-other", prod_type_id=portfolio.id)
        self.db.session.add_all([self.product, self.other_product]); self.db.session.flush()

        self.engagement = NativeEngagement(product_id=self.product.id, name="Development")
        self.db.session.add(self.engagement); self.db.session.flush()

        self.env = NativeEnvironment(product_id=self.product.id, project_id=self.engagement.id,
                                     name="Development", type="ci_cd", status="active")
        self.other_env = NativeEnvironment(product_id=self.other_product.id, project_id=None,
                                           name="Other", type="ci_cd", status="active")
        self.db.session.add_all([self.env, self.other_env]); self.db.session.flush()

        tool = NativeScanTool(name="Tool A02")
        self.db.session.add(tool); self.db.session.flush()
        self.test = NativeTest(environment_id=self.env.id, scan_tool_id=tool.id,
                               title="Manual Assessment", scan_date=date.today())
        self.other_test = NativeTest(environment_id=self.other_env.id, scan_tool_id=tool.id,
                                     title="Manual Assessment", scan_date=date.today())
        self.db.session.add_all([self.test, self.other_test]); self.db.session.flush()
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -----------------------------------------------------------

    def _finding(self, title, test=None):
        from models.native import NativeFinding
        f = NativeFinding(test_id=(test or self.test).id, title=title, severity="High",
                          date=date.today(), active=True)
        self.db.session.add(f); self.db.session.flush()
        return f

    def _dependents_for(self, finding):
        """One row in each of the four unlinked tables."""
        from models.dashboard import AIReview, AIReviewJob, FindingClassification, IssueLink
        self.db.session.add_all([
            FindingClassification(finding_id=finding.id, source_type='sca'),
            IssueLink(finding_id=finding.id, tracker_type='gitlab',
                      issue_url=f'https://gitlab.example/issues/{finding.id}'),
            AIReview(finding_id=finding.id, status_type='ai', user_email='a02admin@test.com',
                     user_name='Admin', verdict='needs_review'),
            AIReviewJob(finding_id=finding.id, flow='single', status='queued'),
        ])
        self.db.session.flush()

    def _counts_for(self, finding_id):
        from models.dashboard import AIReview, AIReviewJob, FindingClassification, IssueLink
        return {
            m.__tablename__: self.db.session.query(m).filter_by(finding_id=finding_id).count()
            for m in (FindingClassification, IssueLink, AIReview, AIReviewJob)
        }

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin.id
            sess["_fresh"] = True

    # -- the unlinked dependents -------------------------------------------

    def test_deleting_an_environment_removes_its_findings_dependent_rows(self):
        doomed = self._finding("doomed")
        survivor = self._finding("survivor", test=self.other_test)
        self._dependents_for(doomed)
        self._dependents_for(survivor)
        self.db.session.commit()
        doomed_id, survivor_id = doomed.id, survivor.id

        self._login()
        self.client.post(f'/config/products/{self.product.id}/environments', data={
            'action': 'delete', 'id': self.env.id,
        }, follow_redirects=True)

        self.assertEqual(set(self._counts_for(doomed_id).values()), {0},
                         "every unlinked dependent of a deleted finding must go with it")
        self.assertEqual(set(self._counts_for(survivor_id).values()), {1},
                         "another finding's rows must not be touched")

    def test_single_finding_delete_removes_its_dependent_rows(self):
        doomed = self._finding("doomed")
        self._dependents_for(doomed)
        self.db.session.commit()
        doomed_id = doomed.id

        self._login()
        self.client.post(f'/config/environments/{self.env.id}/findings', data={
            'action': 'delete', 'id': doomed_id,
        }, follow_redirects=True)

        from models.native import NativeFinding
        self.assertIsNone(self.db.session.get(NativeFinding, doomed_id))
        self.assertEqual(set(self._counts_for(doomed_id).values()), {0})

    def test_the_removed_engagement_delete_path_changes_nothing(self):
        """`hierarchy-04` removed the Engagement management layer.

        Its delete action used to cascade through an engagement into its
        environments' findings. The path now refuses POST outright, so the
        contract to hold is the opposite of the original one: nothing is
        deleted, and nothing is detached either — a half-applied cleanup with
        no delete behind it would be the worst of both.
        """
        from models.native import NativeEngagement, NativeFinding
        doomed = self._finding("doomed")
        self._dependents_for(doomed)
        self.db.session.commit()
        doomed_id = doomed.id

        self._login()
        resp = self.client.post(f'/config/products/{self.product.id}/projects', data={
            'action': 'delete', 'id': self.engagement.id,
        })

        self.assertEqual(resp.status_code, 405)
        self.assertIsNotNone(self.db.session.get(NativeEngagement, self.engagement.id))
        self.assertIsNotNone(self.db.session.get(NativeFinding, doomed_id))
        self.assertEqual(set(self._counts_for(doomed_id).values()), {1})

    def test_a_product_delete_still_reaches_engagement_linked_findings(self):
        """The coverage the removed path used to carry has to live somewhere.

        `self.env` is engagement-linked (`project_id` set). Deleting the
        product must still detach and remove its findings' dependent rows —
        `finding_scope_for_product` reaches them via `product_id`, which every
        environment carries.
        """
        from models.native import NativeFinding
        doomed = self._finding("doomed")
        self._dependents_for(doomed)
        self.db.session.commit()
        doomed_id = doomed.id
        self.assertIsNotNone(self.env.project_id, "fixture must be engagement-linked")

        self._login()
        self.client.post('/config/products', data={
            'action': 'delete', 'id': self.product.id,
        }, follow_redirects=True)

        self.assertIsNone(self.db.session.get(NativeFinding, doomed_id))
        self.assertEqual(set(self._counts_for(doomed_id).values()), {0})

    def test_product_delete_removes_dependent_rows(self):
        doomed = self._finding("doomed")
        survivor = self._finding("survivor", test=self.other_test)
        self._dependents_for(doomed)
        self._dependents_for(survivor)
        self.db.session.commit()
        doomed_id, survivor_id = doomed.id, survivor.id

        self._login()
        self.client.post('/config/products', data={
            'action': 'delete', 'id': self.product.id,
        }, follow_redirects=True)

        self.assertEqual(set(self._counts_for(doomed_id).values()), {0})
        self.assertEqual(set(self._counts_for(survivor_id).values()), {1})

    # -- duplicates ---------------------------------------------------------

    def test_a_surviving_duplicate_is_promoted_not_left_flagged(self):
        """Clearing the pointer alone would hide the finding.

        `duplicate` is excluded from the robust active set, so a row still
        flagged as a duplicate of nothing is risk that left the picture without
        anyone resolving it.
        """
        from models.native import NativeFinding

        original = self._finding("original")
        self.db.session.flush()
        copy = self._finding("copy", test=self.other_test)
        copy.duplicate = True
        copy.duplicate_of_id = original.id
        copy.duplicate_algorithm = 'hash'
        self.db.session.commit()
        copy_id = copy.id

        self._login()
        self.client.post(f'/config/products/{self.product.id}/environments', data={
            'action': 'delete', 'id': self.env.id,
        }, follow_redirects=True)

        self.db.session.expire_all()
        promoted = self.db.session.get(NativeFinding, copy_id)
        self.assertIsNotNone(promoted, "the surviving copy must not be deleted")
        self.assertIsNone(promoted.duplicate_of_id)
        self.assertFalse(promoted.duplicate,
                         "a duplicate of a deleted original is a finding, not a duplicate")
        self.assertTrue(promoted.active)

    def test_a_duplicate_inside_the_same_scope_is_simply_deleted(self):
        from models.native import NativeFinding

        original = self._finding("original")
        self.db.session.flush()
        copy = self._finding("copy")          # same environment: goes too
        copy.duplicate = True
        copy.duplicate_of_id = original.id
        self.db.session.commit()
        copy_id, original_id = copy.id, original.id

        self._login()
        self.client.post(f'/config/products/{self.product.id}/environments', data={
            'action': 'delete', 'id': self.env.id,
        }, follow_redirects=True)

        self.assertIsNone(self.db.session.get(NativeFinding, copy_id))
        self.assertIsNone(self.db.session.get(NativeFinding, original_id))

    # -- audit and transactionality ----------------------------------------

    def test_audit_records_what_was_severed(self):
        from models.dashboard import AuditLog
        from models.native import NativeFinding

        doomed = self._finding("doomed")
        self._dependents_for(doomed)
        copy = self._finding("copy", test=self.other_test)
        copy.duplicate = True
        copy.duplicate_of_id = doomed.id
        self.db.session.commit()

        self._login()
        self.client.post(f'/config/products/{self.product.id}/environments', data={
            'action': 'delete', 'id': self.env.id,
        }, follow_redirects=True)

        entry = (self.db.session.query(AuditLog)
                 .filter(AuditLog.action == 'delete_environment')
                 .order_by(AuditLog.id.desc()).first())
        self.assertIsNotNone(entry)
        self.assertIn('promoted', entry.detail)
        self.assertIn('finding_classification', entry.detail)
        self.assertIn('gitlab.example', entry.detail,
                      "the tracker issue survives the delete, so its URL belongs in the record")

    def test_cleanup_and_delete_share_one_transaction(self):
        """A failed delete must not leave findings stripped of their history."""
        from unittest.mock import patch
        from models.dashboard import FindingClassification
        from models.native import NativeFinding

        doomed = self._finding("doomed")
        self._dependents_for(doomed)
        self.db.session.commit()
        doomed_id = doomed.id

        self._login()
        with patch('routes.config.db.session.commit', side_effect=RuntimeError('boom')):
            with self.assertRaises(RuntimeError):
                self.client.post(f'/config/products/{self.product.id}/environments', data={
                    'action': 'delete', 'id': self.env.id,
                })
        self.db.session.rollback()

        self.assertIsNotNone(self.db.session.get(NativeFinding, doomed_id))
        self.assertEqual(
            self.db.session.query(FindingClassification).filter_by(finding_id=doomed_id).count(), 1,
            "cleanup must roll back with the delete it precedes")

    def test_all_delete_paths_roll_back_when_audit_fails(self):
        from unittest.mock import patch
        from models.native import NativeFinding
        doomed = self._finding('audit protected')
        self._dependents_for(doomed)
        self.db.session.commit()
        finding_id = doomed.id
        # The Engagement delete path is gone (hierarchy-04); the three that
        # remain are every route that still deletes findings.
        cases = [
            ('/config/products', self.product.id),
            (f'/config/products/{self.product.id}/environments', self.env.id),
            (f'/config/environments/{self.env.id}/findings', finding_id),
        ]
        self._login()
        for url, target_id in cases:
            with self.subTest(url=url):
                with patch('routes.config.log_action', side_effect=RuntimeError('audit unavailable')):
                    with self.assertRaises(RuntimeError):
                        self.client.post(url, data={'action': 'delete', 'id': target_id})
                self.db.session.expire_all()
                self.assertIsNotNone(self.db.session.get(NativeFinding, finding_id))
                self.assertEqual(set(self._counts_for(finding_id).values()), {1})

    def test_environment_without_findings_still_deletes(self):
        from models.native import NativeEnvironment

        self._login()
        self.client.post(f'/config/products/{self.other_product.id}/environments', data={
            'action': 'delete', 'id': self.other_env.id,
        }, follow_redirects=True)
        self.assertIsNone(self.db.session.get(NativeEnvironment, self.other_env.id))


if __name__ == "__main__":
    unittest.main()
