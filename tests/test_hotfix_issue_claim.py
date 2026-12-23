"""ISSUE-CLAIM-HOTFIX (2026-10-24): no issue could be created in production.

Production's `issue_link.gitlab_issue_url` was still NOT NULL (built by migration 003 from the model of that day; 044
dropped the NOT NULL of the two other legacy GitLab columns, not this one). The claim (`link_state='creating'`) is
inserted before the tracker answers, without a URL, so every claim failed on the NOT NULL; `_claim` read every
IntegrityError as "the finding already has a claim", found no row, and the creation answered IN_PROGRESS forever. A
`create_all()` schema builds the column nullable, so no test saw it.

Here the test schema is given production's shape (the column NOT NULL) and:
- without migration 259 a claim raises and the creation answers FAILED with a reference, never IN_PROGRESS, for a
  person's creation and for a rule's (its outbox row records the reference); a group's claim raises too;
- migration 259 drops the NOT NULL, and a second run is a no-op;
- after it, a rule-staged creation (the failed row, retried) and a person's single creation open their issues;
- a real second claim on one finding still answers IN_PROGRESS, then ALREADY_LINKED, and only a duplicate on the
  finding's own key is read as one (a duplicate primary key is not).

The tracker is a recording fake; nothing leaves the process.
"""
import os
import sys
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.intg12_support import RuleCase, naive_utc_now  # noqa: E402
from tests.intg02c_support import PROJECT  # noqa: E402


class _ProductionShapeCase(RuleCase):
    """A bound Project and a live rule's machinery (RuleCase), on an `issue_link` whose `gitlab_issue_url` is NOT NULL
    as production's was before migration 259."""

    def setUp(self):
        super().setUp()
        self.production_shape()

    def quiet(self):
        """End the session's transaction, so a schema statement on another connection does not wait for it."""
        self.db.session.commit()

    def production_shape(self):
        from sqlalchemy import text
        self.quiet()
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE issue_link ALTER COLUMN gitlab_issue_url SET NOT NULL'))

    def url_not_null(self):
        from sqlalchemy import text
        with self.db.engine.connect() as conn:
            return conn.execute(text(
                "SELECT attnotnull FROM pg_attribute WHERE attrelid = to_regclass('issue_link') "
                "AND attname = 'gitlab_issue_url'")).scalar()

    def migrate_259(self):
        from services import migration_service
        self.quiet()
        return migration_service._migrate_259_issue_link_gitlab_issue_url_nullable(self.app)

    def links(self):
        from models.dashboard import IssueLink
        self.db.session.expire_all()
        return self.db.session.query(IssueLink).order_by(IssueLink.id).all()

    def create(self, finding_id):
        from services import issue_creation_service as creation
        return creation.create_issue_for_finding(finding_id, PROJECT, 'gitlab', tracker=self.tracker)

    def open_group(self):
        from models.native import NativeIssueGroup
        group = NativeIssueGroup(rule_id=None, project_id=self.project_id, group_key='hotfix-group',
                                 component_name='log4j-core', component_version='2.14.1', state='open',
                                 opened_at=naive_utc_now(), member_count=0)
        self.db.session.add(group)
        self.db.session.commit()
        return group.id


class WithoutMigration259Test(_ProductionShapeCase):

    def test_a_claim_raises_and_the_creation_fails_with_a_reference(self):
        from sqlalchemy.exc import IntegrityError
        from services import issue_creation_service as creation
        from services import issue_group_service as groups
        self.assertTrue(self.url_not_null())
        finding = self.make_finding('person')

        with self.assertRaises(IntegrityError):
            creation._claim(finding, 'gitlab', PROJECT)
        outcome = self.create(finding)

        self.assertEqual(outcome.status, creation.FAILED)
        self.assertTrue(outcome.reference)
        self.assertEqual(self.tracker.created, 0)
        self.assertEqual(self.links(), [])
        # The group's claim raises the same way (it never read a NOT NULL as "the group has a row").
        group_id = self.open_group()
        with self.assertRaises(IntegrityError):
            groups._claim(group_id, 'gitlab', PROJECT)
        self.assertEqual(self.links(), [])

    def test_a_rule_creation_fails_with_a_reference_then_succeeds_once_259_ran(self):
        from models.native import NativeLifecycleOutbox
        finding = self.make_finding('rule')
        rule_id = self.make_rule()
        self.run_rules()
        self.assertEqual(self.staged_findings(), [finding])

        self.deliver()

        row = self.creations()[0]
        self.assertEqual(row.status, NativeLifecycleOutbox.STATUS_FAILED)
        self.assertIn('reference', row.last_error)
        self.assertNotIn('being created elsewhere', row.last_error)
        self.assertEqual(self.tracker.created, 0)
        self.assertEqual(self.links(), [])
        self.assertEqual(self.decisions(rule_id), [(finding, 'staged', None)])

        # The deploy: 259 runs, and the row's next attempt (not yet a dead letter) opens the issue on its own.
        self.assertTrue(self.migrate_259())
        row.next_attempt_at = naive_utc_now() - timedelta(seconds=1)
        self.db.session.commit()
        self.deliver()

        self.assertEqual(self.tracker.created, 1)
        link = self.link_of(finding)
        self.assertTrue(link.is_linked)
        self.assertEqual(link.gitlab_issue_url, link.issue_url)
        self.assertEqual(self.creations()[0].status, NativeLifecycleOutbox.STATUS_DELIVERED)
        self.assertEqual(self.decisions(rule_id), [(finding, 'created', None)])


class Migration259Test(_ProductionShapeCase):

    def test_migration_259_drops_the_not_null_and_a_second_run_is_a_no_op(self):
        from services import migration_service
        self.assertTrue(self.url_not_null())
        self.assertTrue(self.migrate_259())
        self.assertFalse(self.url_not_null())
        self.assertFalse(self.migrate_259())
        self.assertFalse(self.url_not_null())
        self.assertIn('259_issue_link_gitlab_issue_url_nullable',
                      [name for name, _fn in migration_service._migration_list()])


class AfterMigration259Test(_ProductionShapeCase):

    def setUp(self):
        super().setUp()
        self.assertTrue(self.migrate_259())

    def test_a_person_creates_the_issue_from_the_finding_page(self):
        finding = self.make_finding('person')
        client = self.client_for(self.admin)
        data = {'tracker_type': 'gitlab', 'project_path': PROJECT, 'title': 'T', 'description': 'B'}
        with patch('services.issue_tracker.registry.get_tracker', return_value=self.tracker):
            response = client.post(f'/finding/{finding}/issue', data=data)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.tracker.created, 1)
        link = self.link_of(finding)
        self.assertTrue(link.is_linked)
        self.assertEqual(link.gitlab_issue_url, link.issue_url)
        self.assertEqual(self.flashes(client)[0][0], 'success')

    def test_a_rule_staged_creation_opens_its_issue(self):
        finding = self.make_finding('rule')
        rule_id = self.make_rule()
        self.run_rules()
        self.deliver()

        self.assertEqual(self.tracker.created, 1)
        self.assertTrue(self.link_of(finding).is_linked)
        self.assertEqual(self.decisions(rule_id), [(finding, 'created', None)])

    def test_a_real_second_claim_still_answers_in_progress_then_already_linked(self):
        from models.dashboard import IssueLink, LINK_LINKED
        from services import issue_creation_service as creation
        from services import issue_group_service as groups
        finding = self.make_finding('twice')

        claim_id = creation._claim(finding, 'gitlab', PROJECT)
        self.assertIsInstance(claim_id, int)
        self.assertIsNone(creation._claim(finding, 'gitlab', PROJECT))
        outcome = self.create(finding)
        self.assertEqual(outcome.status, creation.IN_PROGRESS)
        self.assertEqual(self.tracker.created, 0)

        self.db.session.query(IssueLink).filter_by(id=claim_id).update(
            {'link_state': LINK_LINKED, 'issue_number': '7', 'issue_url': 'https://gitlab.example/grp/app/-/issues/7'})
        self.db.session.commit()
        outcome = self.create(finding)
        self.assertEqual(outcome.status, creation.ALREADY_LINKED)
        self.assertEqual(self.tracker.created, 0)

        group_id = self.open_group()
        self.assertIsInstance(groups._claim(group_id, 'gitlab', PROJECT), int)
        self.assertIsNone(groups._claim(group_id, 'gitlab', PROJECT))

    def test_only_a_duplicate_on_the_finding_key_is_a_lost_race(self):
        from sqlalchemy.exc import IntegrityError
        from models.dashboard import IssueLink, LINK_CREATING
        from services import issue_creation_service as creation
        from services import issue_group_service as groups
        first, second = self.make_finding('first'), self.make_finding('second')
        claim_id = creation._claim(first, 'gitlab', PROJECT)

        def duplicate(**values):
            try:
                with self.db.session.begin_nested():
                    self.db.session.add(IssueLink(tracker_type='gitlab', link_state=LINK_CREATING, **values))
                    self.db.session.flush()
            except IntegrityError as exc:
                self.db.session.rollback()
                return exc
            self.fail('the INSERT went through')

        same_finding = duplicate(finding_id=first)
        same_id = duplicate(id=claim_id, finding_id=second)
        self.assertTrue(groups._is_unique_violation(same_finding, groups.FINDING_CLAIM_KEY))
        self.assertTrue(groups._is_unique_violation(same_id))
        self.assertFalse(groups._is_unique_violation(same_id, groups.FINDING_CLAIM_KEY))


if __name__ == '__main__':
    unittest.main()
