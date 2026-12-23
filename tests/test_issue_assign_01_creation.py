"""ISSUE-ASSIGN-01: the creation paths use the Project's people from Access.

`issue_creation_service.create_issue_for_finding` and `issue_group_service.create_issue_for_group` pass the Developer's
e-mail as `assignee_email`, and after an issue was created in this call, on GitLab only, post one comment that
mentions the Owner and the other developers. A claim that is already linked posts nothing; a refused creation posts
nothing; a lookup or a comment that fails never fails the creation. The tracker is a recording fake; nothing leaves
the process.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg02c_support import PROJECT, PartCCase  # noqa: E402

T0 = datetime(2026, 1, 1, 9, 0, 0)

USERS = {'owner@example.com': {'id': 10, 'username': 'owner.name'},
         'dev1@example.com': {'id': 11, 'username': 'dev1'},
         'dev2@example.com': {'id': 12, 'username': 'dev2'},
         'dev3@example.com': {'id': 13, 'username': 'dev3'}}
COMMENT = ("Opened from the dashboard for this project's people.\nOwner: @owner.name\n"
           "Developers: @dev2, @dev3")


class PeopleTracker:
    """A GitLab adapter stand-in without the base class; `calls` is the order of what was asked of it."""

    def __init__(self, *, result=None, lookup_raises=False, comment_raises=False, comment_ok=True):
        self.result = result
        self.lookup_raises, self.comment_raises, self.comment_ok = lookup_raises, comment_raises, comment_ok
        self.calls, self.assignee_emails, self.comments = [], [], []

    def create_issue(self, project_ref, title, description, labels=None, assignee_email=None, start_date=None,
                     due_date=None, **_extra):
        self.calls.append('create_issue')
        self.assignee_emails.append(assignee_email)
        if self.result is not None:
            return self.result
        number = str(100 + len(self.assignee_emails))
        return True, {'number': number, 'url': f'https://gitlab.example.com/{project_ref}/-/issues/{number}',
                      'issue_id': str(9000 + int(number)), 'project_id': 77,
                      'raw': {'assignees': [{'id': 11}] if assignee_email else []}}

    def find_user_by_email(self, email):
        self.calls.append('find_user_by_email')
        if self.lookup_raises:
            raise RuntimeError('lookup exploded')
        return USERS.get(email.lower())

    def add_comment(self, project_ref, issue_number, body):
        self.calls.append('add_comment')
        if self.comment_raises:
            raise RuntimeError('comment exploded')
        self.comments.append((project_ref, issue_number, body))
        return (True, '') if self.comment_ok else (False, 'refused (reference abc123)')


class _Case(PartCCase):

    def setUp(self):
        super().setUp()
        self.use_fake_findings_service()
        self.project_id = self.ensure_project()

    def person(self, user_id, email):
        from models.dashboard import User
        user = User(id=user_id, name=user_id.title(), email=email)
        user.role = 'user'
        self.db.session.add(user)
        self.db.session.flush()
        return user

    def grant(self, user_id, level, minutes):
        from models.native import NativeProjectMember
        self.db.session.add(NativeProjectMember(product_id=self.project_id, user_id=user_id, access_level=level,
                                                granted_at=T0 + timedelta(minutes=minutes)))
        self.db.session.flush()

    def team_of_people(self):
        """An owner and three developers; `dev1` was granted first, so the issue is for them."""
        for user_id, email in (('owner', 'owner@example.com'), ('dev3', 'dev3@example.com'),
                               ('dev1', 'dev1@example.com'), ('dev2', 'dev2@example.com')):
            self.person(user_id, email)
        self.grant('dev3', 'developer', 30)
        self.grant('dev1', 'maintainer', 10)
        self.grant('owner', 'owner', 50)
        self.grant('dev2', 'developer', 20)
        self.db.session.commit()

    def create(self, tracker, tracker_type='gitlab', finding_id=None):
        from services import issue_creation_service as creation
        finding_id = finding_id or self.finding()
        return creation.create_issue_for_finding(finding_id, PROJECT, tracker_type, tracker=tracker)


class FindingIssueTest(_Case):

    def test_the_issue_is_assigned_to_the_first_developer_and_the_others_are_mentioned_after_it(self):
        from services.issue_creation_service import CREATED
        self.team_of_people()
        tracker = PeopleTracker()
        outcome = self.create(tracker)
        self.assertEqual(outcome.status, CREATED)
        self.assertEqual(tracker.assignee_emails, ['dev1@example.com'])
        self.assertEqual(tracker.comments, [(PROJECT, '101', COMMENT)])
        self.assertEqual(tracker.calls[0], 'create_issue', 'the comment comes after the issue')
        self.assertEqual(tracker.calls[-1], 'add_comment')

    def test_the_legacy_technical_contact_is_used_only_when_access_has_no_developer(self):
        from models.native import NativeAppUser, NativeProject
        legacy = NativeAppUser(username='legacy', first_name='L', last_name='T', email='legacy.tech@example.com')
        self.db.session.add(legacy)
        self.db.session.flush()
        self.db.session.get(NativeProject, self.project_id).technical_contact_id = legacy.id
        self.db.session.commit()
        tracker = PeopleTracker()
        self.create(tracker)
        self.assertEqual(tracker.assignee_emails, ['legacy.tech@example.com'])

        self.team_of_people()
        other = PeopleTracker()
        self.create(other)
        self.assertEqual(other.assignee_emails, ['dev1@example.com'])

    def test_the_other_trackers_get_the_assignee_and_no_comment(self):
        from services.issue_creation_service import CREATED
        self.team_of_people()
        for tracker_type in ('github',):
            tracker = PeopleTracker()
            outcome = self.create(tracker, tracker_type)
            self.assertEqual(outcome.status, CREATED, tracker_type)
            self.assertEqual(tracker.assignee_emails, ['dev1@example.com'], tracker_type)
            self.assertEqual(tracker.calls, ['create_issue'], tracker_type)

    def test_a_finding_that_is_already_linked_gets_no_second_comment(self):
        from services.issue_creation_service import ALREADY_LINKED, CREATED
        self.team_of_people()
        finding_id = self.finding()
        tracker = PeopleTracker()
        self.assertEqual(self.create(tracker, finding_id=finding_id).status, CREATED)
        self.assertEqual(self.create(tracker, finding_id=finding_id).status, ALREADY_LINKED)
        self.assertEqual(tracker.assignee_emails, ['dev1@example.com'])
        self.assertEqual(len(tracker.comments), 1)

    def test_a_refused_creation_posts_nothing(self):
        from services.issue_creation_service import FAILED
        self.team_of_people()
        tracker = PeopleTracker(result=(False, {'error': 'Permission denied'}))
        self.assertEqual(self.create(tracker).status, FAILED)
        self.assertEqual(tracker.calls, ['create_issue'])

    def test_a_failed_lookup_or_comment_never_fails_the_creation(self):
        from services.issue_creation_service import CREATED
        self.team_of_people()
        for tracker in (PeopleTracker(lookup_raises=True), PeopleTracker(comment_raises=True),
                        PeopleTracker(comment_ok=False)):
            outcome = self.create(tracker)
            self.assertEqual(outcome.status, CREATED)
            self.assertIsNotNone(outcome.link)
            self.assertTrue(outcome.link.is_linked)

    def test_nobody_found_still_opens_the_issue_and_logs_a_warning(self):
        from services.issue_creation_service import CREATED
        tracker = PeopleTracker()
        with self.assertLogs('services.issue_people', level='WARNING') as logged:
            outcome = self.create(tracker)
        self.assertEqual(outcome.status, CREATED)
        self.assertEqual(tracker.assignee_emails, [None])
        self.assertEqual(tracker.calls, ['create_issue'])
        self.assertIn('no developer', '\n'.join(logged.output))

    def test_an_assignee_gitlab_did_not_take_is_logged_without_the_address(self):
        self.person('ghost', 'ghost@example.com')
        self.grant('ghost', 'developer', 1)
        self.db.session.commit()
        tracker = PeopleTracker()
        tracker.create_issue = lambda *a, assignee_email=None, **k: (
            True, {'number': '7', 'url': 'https://gitlab.example.com/g/p/-/issues/7', 'issue_id': '9007',
                   'project_id': 77, 'raw': {'assignees': []}})
        with self.assertLogs('services.issue_people', level='WARNING') as logged:
            self.create(tracker)
        text = '\n'.join(logged.output)
        self.assertIn('ghost', text)
        self.assertNotIn('@example.com', text)

    def test_the_finding_dict_has_no_technical_contact_email_any_more(self):
        from pathlib import Path
        source = Path(__file__).resolve().parent.parent / 'services' / 'findings_service.py'
        self.assertNotIn('technical_contact_email', source.read_text())


class LookupFailureTest(_Case):

    def test_a_connection_that_cannot_be_resolved_leaves_the_issue_unassigned_but_created(self):
        """The e-mail lookup reads the connection (settings, database); when that raises, the creation goes on."""
        from unittest.mock import patch
        from services.gitlab_service import GitLabService
        from services.issue_creation_service import CREATED
        from services.issue_tracker.gitlab import GitLabTrackerService
        self.team_of_people()

        class Adapter(GitLabTrackerService):
            connection_id = None

        tracker = Adapter.__new__(Adapter)
        tracker._unavailable, tracker._token, tracker._gl = None, 'tok', GitLabService()
        sent = {}

        def create_issue(_self, token, project, title, description, labels=None, assignee_ids=None, **_kw):
            sent['assignee_ids'] = assignee_ids
            return True, {'iid': 5, 'id': 9005, 'project_id': 77, 'assignees': [],
                          'web_url': f'https://gitlab.example.com/{project}/-/issues/5'}

        with patch.object(GitLabService, 'connection', side_effect=RuntimeError('settings unreadable')), \
                patch.object(GitLabService, 'create_issue', create_issue):
            outcome = self.create(tracker)
        self.assertEqual(outcome.status, CREATED)
        self.assertEqual(sent['assignee_ids'], [])
        self.assertTrue(outcome.link.is_linked)


class GroupIssueTest(_Case):

    def setUp(self):
        super().setUp()
        # A group's issue goes only where the Project's binding says (`binding_only`): a Project without a resolved
        # target is refused as unbound before any tracker call. These tests are about the people, so the target
        # decision is fixed to an allowed one (the automatic target answers with no binding row).
        from unittest.mock import patch
        from services import issue_group_service as groups
        from services.issue_target_service import ALLOWED_RESOLVED, TargetDecision
        allowed = TargetDecision(True, ALLOWED_RESOLVED, (PROJECT,), None)
        patcher = patch.object(groups, 'creation_decision_for', return_value=allowed)
        patcher.start()
        self.addCleanup(patcher.stop)

    def group(self):
        """An open group of one open finding of `log4j-core` 2.14.1 in the Project; its id."""
        from models.native import NativeFinding
        from services import issue_group_service as groups
        from datetime import date
        self.ensure_project()
        finding = NativeFinding(test_id=self._test_id, title='log4j', severity='High', date=date.today(), active=True,
                                verified=False, component_name='log4j-core', component_version='2.14.1')
        self.db.session.add(finding)
        self.db.session.commit()
        identity = groups.group_identity(finding)
        group, _created = groups.create_group(self.db.session, rule_id=None, project_id=self.project_id,
                                              identity=identity)
        groups.add_member(self.db.session, group.id, finding.id)
        self.db.session.commit()
        return group.id

    def test_a_group_issue_is_assigned_and_mentions_the_people(self):
        from services import issue_creation_service as creation
        from services import issue_group_service as groups
        self.team_of_people()
        tracker = PeopleTracker()
        outcome = groups.create_issue_for_group(self.group(), PROJECT, 'gitlab', tracker=tracker)
        self.assertEqual(outcome.status, creation.CREATED)
        self.assertEqual(tracker.assignee_emails, ['dev1@example.com'])
        self.assertEqual(tracker.comments, [(PROJECT, '101', COMMENT)])

    def test_a_group_issue_on_another_tracker_has_the_assignee_and_no_comment(self):
        from services import issue_group_service as groups
        self.team_of_people()
        tracker = PeopleTracker()
        groups.create_issue_for_group(self.group(), PROJECT, 'github', tracker=tracker)
        self.assertEqual(tracker.assignee_emails, ['dev1@example.com'])
        self.assertEqual(tracker.calls, ['create_issue'])

    def test_a_group_issue_with_a_failing_comment_is_still_created(self):
        from services import issue_creation_service as creation
        from services import issue_group_service as groups
        self.team_of_people()
        outcome = groups.create_issue_for_group(self.group(), PROJECT, 'gitlab',
                                                tracker=PeopleTracker(comment_raises=True))
        self.assertEqual(outcome.status, creation.CREATED)


if __name__ == '__main__':
    unittest.main()
