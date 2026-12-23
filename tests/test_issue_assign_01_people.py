"""ISSUE-ASSIGN-01: who an issue is for -- grant order, the resolver, the exact GitLab e-mail match and the comment.

- `get_all_grantees_for_project` and `get_all_grantees_bulk` (and so the primary-contact resolvers and
  `get_primary_owner_name`) answer in grant order: the earliest grant first inside a source, the sources in their
  fixed sequence; the single and the bulk resolver agree.
- `issue_people.resolve_issue_people`: the assignee is the Developer the finding page shows, the legacy technical
  contact only when Access has none; the mentions are the Owner first (legacy product manager as the fallback), then
  the other developers and maintainers, deduplicated, the assignee left out, nobody without an e-mail.
- `GitLabService.find_user_by_email`: the result whose `email` or `public_email` equals the address, ignoring case,
  never just the first hit; cached per connection and address; a failed request is not cached.
- `issue_people.announce`: the comment text, only on GitLab, never raising, no address in a warning.

Nothing leaves the process.
"""
import os
import sys
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg02c_support import PartCCase  # noqa: E402

T0 = datetime(2026, 1, 1, 9, 0, 0)


def at(minutes):
    return T0 + timedelta(minutes=minutes)


class _PeopleCase(PartCCase):
    """A Project in a portfolio; people and grants on demand."""

    def setUp(self):
        super().setUp()
        self.project_id = self.ensure_project()
        from models.native import NativeProject
        self.project = self.db.session.get(NativeProject, self.project_id)
        self.portfolio_id = self.project.prod_type_id

    def person(self, user_id, email='default', name=None):
        from models.dashboard import User
        if email == 'default':
            email = f'{user_id}@example.com'
        user = User(id=user_id, name=name or user_id.title(), email=email)
        user.role = 'user'
        self.db.session.add(user)
        self.db.session.flush()
        return user

    def grant(self, user, level, granted_at=None):
        from models.native import NativeProjectMember
        row = NativeProjectMember(product_id=self.project_id, user_id=user.id, access_level=level,
                                  granted_at=granted_at)
        self.db.session.add(row)
        self.db.session.flush()
        if granted_at is None:
            self.without_timestamp(NativeProjectMember, NativeProjectMember.product_id == self.project_id, user.id)

    def without_timestamp(self, model, scope, user_id):
        """Make the user's grant timestamp NULL, as a row from before the column existed has it. The ORM leaves a
        None attribute out of the INSERT, so the column default (now) fills it; only an UPDATE can store the NULL."""
        self.db.session.execute(
            model.__table__.update().where(scope, model.user_id == user_id).values(granted_at=None))
        self.db.session.expire_all()

    def grant_portfolio(self, user, level, granted_at=None):
        from models.native import NativeProductMember
        row = NativeProductMember(product_type_id=self.portfolio_id, user_id=user.id, access_level=level,
                                  granted_at=granted_at)
        self.db.session.add(row)
        self.db.session.flush()
        if granted_at is None:
            self.without_timestamp(NativeProductMember, NativeProductMember.product_type_id == self.portfolio_id,
                                   user.id)

    def team(self, name, members, level, granted_at=None, project=True):
        """A team of `members` [(user, joined_at)] granted `level` on the Project (or its portfolio)."""
        from models.native import (NativeProductTeam, NativeProjectTeam, NativeTeam, NativeTeamMember)
        team = NativeTeam(name=name)
        self.db.session.add(team)
        self.db.session.flush()
        for user, joined_at in members:
            self.db.session.add(NativeTeamMember(team_id=team.id, user_id=user.id, joined_at=joined_at))
        if project:
            self.db.session.add(NativeProjectTeam(product_id=self.project_id, team_id=team.id, access_level=level,
                                                  granted_at=granted_at))
        else:
            self.db.session.add(NativeProductTeam(product_type_id=self.portfolio_id, team_id=team.id,
                                                  access_level=level, granted_at=granted_at))
        self.db.session.flush()
        return team

    def single(self):
        from services.access_service import get_all_grantees_for_project
        return [uid for uid, _ in get_all_grantees_for_project(self.project_id)]

    def bulk(self):
        from services.access_service import get_all_grantees_bulk
        return [uid for uid, _ in get_all_grantees_bulk([self.project_id])[self.project_id]]


class GrantOrderTest(_PeopleCase):

    def test_the_earliest_grant_comes_first_whatever_the_insertion_order(self):
        late, early, middle = self.person('late'), self.person('early'), self.person('middle')
        self.grant(late, 'developer', at(30))
        self.grant(early, 'developer', at(1))
        self.grant(middle, 'developer', at(10))
        self.db.session.commit()
        self.assertEqual(self.single(), ['early', 'middle', 'late'])
        self.assertEqual(self.bulk(), self.single())

    def test_a_grant_without_a_timestamp_counts_as_the_earliest_and_the_user_breaks_a_tie(self):
        a, b, c = self.person('a-user'), self.person('b-user'), self.person('c-user')
        self.grant(c, 'developer', at(5))
        self.grant(b, 'developer', at(5))
        self.grant(a, 'developer', None)
        self.db.session.commit()
        self.assertEqual(self.single(), ['a-user', 'b-user', 'c-user'])
        self.assertEqual(self.bulk(), self.single())

    def test_the_sources_keep_their_sequence(self):
        """Project members, portfolio members, project teams, portfolio teams -- not one merged timeline."""
        direct, portfolio = self.person('direct'), self.person('portfolio')
        team_user, portfolio_team_user = self.person('team-user'), self.person('portfolio-team-user')
        self.grant_portfolio(portfolio, 'developer', at(1))
        self.team('portfolio team', [(portfolio_team_user, at(1))], 'developer', at(1), project=False)
        self.team('project team', [(team_user, at(1))], 'developer', at(2))
        self.grant(direct, 'developer', at(50))
        self.db.session.commit()
        self.assertEqual(self.single(), ['direct', 'portfolio', 'team-user', 'portfolio-team-user'])
        self.assertEqual(self.bulk(), self.single())

    def test_teams_and_their_members_are_in_grant_order(self):
        first, second, third, fourth = (self.person(n) for n in ('m1', 'm2', 'm3', 'm4'))
        # The later-granted team is created first; inside a team the earlier-joined member comes first.
        self.team('late team', [(fourth, at(1))], 'developer', at(40))
        self.team('early team', [(third, at(9)), (first, at(2)), (second, at(5))], 'developer', at(3))
        self.db.session.commit()
        self.assertEqual(self.single(), ['m1', 'm2', 'm3', 'm4'])
        self.assertEqual(self.bulk(), self.single())

    def test_the_first_developer_and_owner_are_the_same_in_the_single_and_the_bulk_contacts(self):
        from services.access_service import get_primary_contacts_bulk, get_primary_contacts_for_project
        d_late, d_early = self.person('dev-late'), self.person('dev-early')
        o_late, o_early = self.person('own-late'), self.person('own-early')
        self.grant(d_late, 'developer', at(20))
        self.grant(o_late, 'owner', at(21))
        self.grant(d_early, 'maintainer', at(2))
        self.grant(o_early, 'owner', at(3))
        self.db.session.commit()
        single = get_primary_contacts_for_project(self.project_id)
        bulk = get_primary_contacts_bulk([self.project_id])[self.project_id]
        self.assertEqual(single['technical_id'], 'dev-early')
        self.assertEqual(single['owner_id'], 'own-early')
        self.assertEqual(bulk, single)

    def test_the_owner_name_of_the_posture_query_is_the_earliest_owner(self):
        from services.access_service import get_primary_owner_name
        late, early = self.person('late-owner', name='Late Owner'), self.person('early-owner', name='Early Owner')
        self.grant(late, 'owner', at(30))
        self.grant(early, 'owner', at(1))
        self.db.session.commit()
        self.assertEqual(get_primary_owner_name(self.project_id), 'Early Owner')


class ResolverTest(_PeopleCase):

    def resolve(self):
        from services.issue_people import resolve_issue_people
        self.db.session.expire_all()
        return resolve_issue_people(self.project_id)

    def legacy(self, role, email):
        from models.native import NativeAppUser
        user = NativeAppUser(username=f'legacy-{role}', first_name='L', last_name=role, email=email)
        self.db.session.add(user)
        self.db.session.flush()
        setattr(self.project, f'{role}_id', user.id)
        self.db.session.commit()
        return user

    def test_the_assignee_is_the_developer_the_page_shows(self):
        from services.access_service import get_primary_contacts_for_project
        second, first = self.person('dev-two'), self.person('dev-one')
        self.grant(second, 'developer', at(9))
        self.grant(first, 'maintainer', at(2))
        self.db.session.commit()
        people = self.resolve()
        self.assertEqual(people.assignee.user_id, get_primary_contacts_for_project(self.project_id)['technical_id'])
        self.assertEqual((people.assignee.user_id, people.assignee.email, people.assignee.role),
                         ('dev-one', 'dev-one@example.com', 'maintainer'))
        self.assertEqual(people.assignee_email, 'dev-one@example.com')

    def test_the_owner_is_mentioned_first_then_the_other_developers_in_grant_order(self):
        owner = self.person('the-owner')
        d1, d2, d3 = self.person('d1'), self.person('d2'), self.person('d3')
        viewer = self.person('a-viewer')
        self.grant(d3, 'developer', at(30))
        self.grant(viewer, 'viewer', at(1))
        self.grant(d1, 'developer', at(10))
        self.grant(owner, 'owner', at(50))
        self.grant(d2, 'maintainer', at(20))
        self.db.session.commit()
        people = self.resolve()
        self.assertEqual(people.assignee.user_id, 'd1')
        self.assertEqual([(m.user_id, m.role) for m in people.mentions],
                         [('the-owner', 'owner'), ('d2', 'maintainer'), ('d3', 'developer')])

    def test_each_address_is_named_once_and_the_assignee_is_not_mentioned(self):
        # The schema keeps two accounts from sharing an address that differs only by case
        # (uq_dashboard_user_email_lower), but not one that differs by surrounding blanks; the resolver trims and
        # lower-cases before it compares.
        first, same_address = self.person('first-dev', 'Dev@Example.com'), self.person('twin-dev', ' dev@example.com ')
        other = self.person('other-dev')
        self.grant(first, 'developer', at(1))
        self.grant(same_address, 'developer', at(2))
        self.grant(other, 'developer', at(3))
        self.db.session.commit()
        people = self.resolve()
        self.assertEqual(people.assignee.user_id, 'first-dev')
        self.assertEqual([m.user_id for m in people.mentions], ['other-dev'])

    def test_a_developer_without_an_address_leaves_the_issue_unassigned_and_is_not_replaced(self):
        nameless, next_dev = self.person('no-address', None), self.person('next-dev')
        self.grant(nameless, 'developer', at(1))
        self.grant(next_dev, 'developer', at(2))
        self.db.session.commit()
        people = self.resolve()
        self.assertIsNone(people.assignee)
        self.assertEqual([m.user_id for m in people.mentions], ['next-dev'])

    def test_a_mentioned_person_without_an_address_is_skipped(self):
        owner, dev, other = self.person('o-user', None), self.person('d-user'), self.person('e-user', '')
        self.grant(owner, 'owner', at(1))
        self.grant(dev, 'developer', at(2))
        self.grant(other, 'developer', at(3))
        self.db.session.commit()
        people = self.resolve()
        self.assertEqual(people.assignee.user_id, 'd-user')
        self.assertEqual(people.mentions, [])

    def test_the_legacy_contacts_answer_only_when_access_has_nobody(self):
        self.legacy('technical_contact', 'legacy.tech@example.com')
        self.legacy('product_manager', 'legacy.manager@example.com')
        people = self.resolve()
        self.assertEqual(people.assignee.email, 'legacy.tech@example.com')
        self.assertEqual([(m.email, m.role) for m in people.mentions], [('legacy.manager@example.com', 'owner')])

        owner, dev = self.person('real-owner'), self.person('real-dev')
        self.grant(owner, 'owner', at(1))
        self.grant(dev, 'developer', at(2))
        self.db.session.commit()
        people = self.resolve()
        self.assertEqual(people.assignee.user_id, 'real-dev')
        self.assertEqual([m.user_id for m in people.mentions], ['real-owner'])

    def test_a_legacy_owner_comes_first_before_the_access_developers(self):
        self.legacy('product_manager', 'legacy.manager@example.com')
        first, second = self.person('first'), self.person('second')
        self.grant(first, 'developer', at(1))
        self.grant(second, 'developer', at(2))
        self.db.session.commit()
        people = self.resolve()
        self.assertEqual(people.assignee.user_id, 'first')
        self.assertEqual([m.email for m in people.mentions], ['legacy.manager@example.com', 'second@example.com'])

    def test_nobody_found_is_an_empty_answer(self):
        people = self.resolve()
        self.assertIsNone(people.assignee)
        self.assertEqual(people.mentions, [])
        from services.issue_people import resolve_issue_people
        self.assertIsNone(resolve_issue_people(None).assignee)


class _FakeResponse:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body

    def json(self):
        return self._body


class _FakeHttp:
    def __init__(self, answers):
        self.answers = list(answers)
        self.gets, self.puts = [], []

    def get(self, path, params=None):
        self.gets.append((path, params))
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer

    def put(self, path, json=None, headers=None):
        self.puts.append((path, json))
        return self.answers.pop(0)


class GitLabUserLookupTest(unittest.TestCase):
    """`GitLabService.find_user_by_email` on a stand-in HTTP client (no app, no database)."""

    def setUp(self):
        from services import gitlab_service
        gitlab_service._USER_CACHE.clear()
        self.addCleanup(gitlab_service._USER_CACHE.clear)
        self.connection = SimpleNamespace(legacy=True, id=None, web_url='https://gitlab.example.com')
        self.http = None

    def service(self, *answers):
        from services.gitlab_service import GitLabService
        self.http = _FakeHttp(answers)
        http = self.http

        @contextmanager
        def client(_self, token, capability=None):
            yield http

        for name, replacement in (('connection', lambda _self: self.connection), ('_client', client)):
            patcher = patch.object(GitLabService, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        return GitLabService()

    def test_the_exact_address_wins_over_the_first_search_hit(self):
        service = self.service(_FakeResponse(200, [
            {'id': 1, 'username': 'dev.other', 'email': 'dev.other@example.com'},
            {'id': 2, 'username': 'dev', 'email': 'DEV@Example.com'}]))
        self.assertEqual(service.find_user_by_email('tok', 'dev@example.com'), {'id': 2, 'username': 'dev'})

    def test_the_public_e_mail_counts_too(self):
        service = self.service(_FakeResponse(200, [
            {'id': 1, 'username': 'a', 'email': 'a@corp.example.com', 'public_email': ''},
            {'id': 2, 'username': 'b', 'email': 'b@corp.example.com', 'public_email': 'Dev@example.com'}]))
        self.assertEqual(service.get_user_by_email('tok', 'dev@example.com'), 2)

    def test_a_fuzzy_hit_that_is_someone_else_is_not_taken(self):
        service = self.service(_FakeResponse(200, [
            {'id': 1, 'username': 'dev2', 'email': 'dev2@example.com'},
            {'id': 3, 'username': 'dev3', 'email': 'xdev@example.com'}]))
        self.assertIsNone(service.find_user_by_email('tok', 'dev@example.com'))

    def test_with_no_address_shown_only_a_single_result_is_accepted(self):
        single = self.service(_FakeResponse(200, [{'id': 7, 'username': 'only'}]))
        self.assertEqual(single.find_user_by_email('tok', 'dev@example.com'), {'id': 7, 'username': 'only'})
        from services import gitlab_service
        gitlab_service._USER_CACHE.clear()
        several = self.service(_FakeResponse(200, [{'id': 7, 'username': 'a'}, {'id': 8, 'username': 'b'}]))
        self.assertIsNone(several.find_user_by_email('tok', 'dev@example.com'))

    def test_an_answered_lookup_is_remembered_found_or_not(self):
        service = self.service(_FakeResponse(200, [{'id': 2, 'username': 'dev', 'email': 'dev@example.com'}]),
                               _FakeResponse(200, []))
        for _ in range(3):
            self.assertEqual(service.find_user_by_email('tok', 'Dev@example.com')['id'], 2)
            self.assertIsNone(service.find_user_by_email('tok', 'nobody@example.com'))
        self.assertEqual(len(self.http.gets), 2, 'one request per address')

    def test_a_remembered_answer_expires(self):
        from services import gitlab_service
        service = self.service(_FakeResponse(200, [{'id': 2, 'username': 'dev', 'email': 'dev@example.com'}]),
                               _FakeResponse(200, [{'id': 3, 'username': 'dev', 'email': 'dev@example.com'}]))
        clock = {'now': 1000.0}
        with patch.object(gitlab_service, 'time', SimpleNamespace(monotonic=lambda: clock['now'])):
            self.assertEqual(service.find_user_by_email('tok', 'dev@example.com')['id'], 2)
            clock['now'] += gitlab_service.USER_LOOKUP_TTL - 1
            self.assertEqual(service.find_user_by_email('tok', 'dev@example.com')['id'], 2)
            clock['now'] += 2
            self.assertEqual(service.find_user_by_email('tok', 'dev@example.com')['id'], 3)

    def test_a_failed_request_is_not_remembered(self):
        service = self.service(_FakeResponse(500, None),
                               _FakeResponse(200, [{'id': 2, 'username': 'dev', 'email': 'dev@example.com'}]))
        self.assertIsNone(service.find_user_by_email('tok', 'dev@example.com'))
        self.assertEqual(service.find_user_by_email('tok', 'dev@example.com')['id'], 2)

    def test_another_connection_does_not_share_the_answer(self):
        service = self.service(_FakeResponse(200, [{'id': 2, 'username': 'dev', 'email': 'dev@example.com'}]),
                               _FakeResponse(200, [{'id': 9, 'username': 'dev', 'email': 'dev@example.com'}]))
        self.assertEqual(service.find_user_by_email('tok', 'dev@example.com')['id'], 2)
        self.connection = SimpleNamespace(legacy=False, id=5, web_url='https://other.example.com')
        self.assertEqual(service.find_user_by_email('tok', 'dev@example.com')['id'], 9)

    def test_a_connection_that_cannot_be_resolved_answers_none_and_is_not_remembered(self):
        from services import gitlab_service
        from services.gitlab_service import GitLabService
        service = self.service(_FakeResponse(200, [{'id': 2, 'username': 'dev', 'email': 'dev@example.com'}]))
        with patch.object(GitLabService, 'connection', side_effect=RuntimeError('settings unreadable')):
            self.assertIsNone(service.find_user_by_email('tok', 'dev@example.com'))
            self.assertIsNone(service.get_user_by_email('tok', 'dev@example.com'))
        self.assertEqual(gitlab_service._USER_CACHE, {})
        self.assertEqual(self.http.gets, [])
        self.assertEqual(service.find_user_by_email('tok', 'dev@example.com')['id'], 2)

    def test_update_issue_assignees_sends_the_ids(self):
        service = self.service(_FakeResponse(200, {'iid': 4}))
        ok, issue = service.update_issue_assignees('tok', 'grp/app', 4, [11])
        self.assertTrue(ok)
        self.assertEqual(self.http.puts, [('/projects/grp%2Fapp/issues/4', {'assignee_ids': [11]})])


class _GitLabFake:
    """A tracker adapter stand-in: GitLab users by address, the comments posted."""

    def __init__(self, users=None, comment_ok=True, lookup_raises=False, comment_raises=False):
        self.users = {k.lower(): v for k, v in (users or {}).items()}
        self.comment_ok, self.lookup_raises, self.comment_raises = comment_ok, lookup_raises, comment_raises
        self.comments = []

    def find_user_by_email(self, email):
        if self.lookup_raises:
            raise RuntimeError('lookup exploded')
        return self.users.get(email.lower())

    def add_comment(self, project_ref, issue_number, body):
        if self.comment_raises:
            raise RuntimeError('comment exploded')
        self.comments.append((project_ref, issue_number, body))
        return (True, '') if self.comment_ok else (False, 'Permission denied (reference abc123)')


class AnnounceTest(unittest.TestCase):

    RESULT = {'number': '42', 'url': 'https://gitlab.example.com/g/p/-/issues/42', 'raw': {'assignees': [{'id': 1}]}}

    @staticmethod
    def people(owner=True, devs=2, assignee=True):
        from services.issue_people import IssuePeople, Person
        mentions = [Person('u-owner', 'owner@example.com', 'owner')] if owner else []
        mentions += [Person(f'u-dev{i}', f'dev{i}@example.com', 'developer') for i in range(2, 2 + devs)]
        return IssuePeople(project_id=7, assignee=Person('u-dev1', 'dev1@example.com', 'developer') if assignee else None,
                           mentions=mentions)

    USERS = {'owner@example.com': {'id': 10, 'username': 'owner.name'}, 'dev2@example.com': {'id': 12, 'username': 'dev2'},
             'dev3@example.com': {'id': 13, 'username': 'dev3'}}

    def announce(self, tracker, people, tracker_type='gitlab', result=None):
        from services.issue_people import announce
        announce(tracker, tracker_type, 'g/p', result or self.RESULT, people, 'finding #5')

    def test_the_comment_names_the_owner_then_the_developers(self):
        tracker = _GitLabFake(self.USERS)
        self.announce(tracker, self.people())
        self.assertEqual(tracker.comments, [(
            'g/p', '42',
            "Opened from the dashboard for this project's people.\nOwner: @owner.name\nDevelopers: @dev2, @dev3")])

    def test_an_empty_line_is_left_out(self):
        tracker = _GitLabFake(self.USERS)
        self.announce(tracker, self.people(devs=0))
        self.assertEqual(tracker.comments[-1][2], "Opened from the dashboard for this project's people.\nOwner: @owner.name")
        self.announce(tracker, self.people(owner=False))
        self.assertEqual(tracker.comments[-1][2],
                         "Opened from the dashboard for this project's people.\nDevelopers: @dev2, @dev3")

    def test_one_comment_only_and_none_when_nobody_resolves(self):
        tracker = _GitLabFake(self.USERS)
        self.announce(tracker, self.people())
        self.assertEqual(len(tracker.comments), 1)
        silent = _GitLabFake({})
        self.announce(silent, self.people())
        self.assertEqual(silent.comments, [])
        none_at_all = _GitLabFake(self.USERS)
        self.announce(none_at_all, self.people(owner=False, devs=0))
        self.assertEqual(none_at_all.comments, [])

    def test_a_person_gitlab_does_not_know_is_left_out_of_the_comment(self):
        users = dict(self.USERS)
        del users['dev2@example.com']
        tracker = _GitLabFake(users)
        self.announce(tracker, self.people())
        self.assertEqual(tracker.comments[0][2].splitlines()[-1], 'Developers: @dev3')

    def test_no_comment_on_another_tracker(self):
        for tracker_type in ('github', 'jira', 'azure_devops'):
            tracker = _GitLabFake(self.USERS)
            self.announce(tracker, self.people(), tracker_type=tracker_type)
            self.assertEqual(tracker.comments, [], tracker_type)

    def test_a_failed_lookup_or_comment_never_raises(self):
        self.announce(_GitLabFake(self.USERS, lookup_raises=True), self.people())
        self.announce(_GitLabFake(self.USERS, comment_raises=True), self.people())
        refused = _GitLabFake(self.USERS, comment_ok=False)
        self.announce(refused, self.people())

    def test_the_warnings_name_user_ids_and_the_issue_never_an_address(self):
        refused = _GitLabFake({'owner@example.com': {'id': 10, 'username': 'owner.name'}}, comment_ok=False)
        no_assignee = {'number': '42', 'raw': {'assignees': []}}
        with self.assertLogs('services.issue_people', level='WARNING') as logged:
            self.announce(refused, self.people(), result=no_assignee)
            self.announce(_GitLabFake(), self.people(assignee=False))
        text = '\n'.join(logged.output)
        self.assertIn('g/p#42', text)
        self.assertIn('u-dev1', text)               # the assignee gitlab did not take
        self.assertIn('u-dev2', text)               # a mention not found
        self.assertIn('refused', text)              # the comment
        self.assertIn('no developer', text)
        self.assertNotIn('@example.com', text)

    def test_no_developer_is_logged_for_every_tracker(self):
        with self.assertLogs('services.issue_people', level='WARNING') as logged:
            self.announce(_GitLabFake(), self.people(assignee=False), tracker_type='github')
        self.assertIn('no developer', '\n'.join(logged.output))


if __name__ == '__main__':
    unittest.main()
