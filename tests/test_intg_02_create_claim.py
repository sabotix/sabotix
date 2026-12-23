"""INTG-02 part A, R1: an issue is created under a claim on the finding -- claim, then tracker, then link.

`services/issue_creation_service.create_issue_for_finding` is the one function behind the single form
(`POST /finding/<id>/issue`) and the bulk action (`bulk_create_issues`). It inserts the `issue_link` row in
`link_state='creating'` before it calls the tracker, so the unique index on `finding_id` decides who creates: the
second request reads the claim and is told "being created" or "already linked", where it used to open a second
issue and then fail on the index with a 500 (H9). A refusal or an exception from the tracker releases the claim.

The tracker is a recording fake: nothing is ever called over the network (the suite refuses outside connections).
The two-session race (two real requests at once) is in tests/test_manual_scan_postgresql.py, as the test rules want.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

SECRET_TEXT = 'INTG02-PROVIDER-SECRET-TEXT'


class RecordingTracker:
    """A tracker adapter stand-in without the base class: the service must not rely on `embed_marker` or
    `find_issues_by_marker` being there (the recording fakes of the older tests have neither)."""

    def __init__(self, results=None, raise_with=None):
        self.results = list(results or [])
        self.raise_with = raise_with
        self.calls = []

    def create_issue(self, project_ref, title, description, labels=None, assignee_email=None,
                     start_date=None, due_date=None):
        self.calls.append({'project_ref': project_ref, 'title': title, 'description': description,
                           'labels': labels, 'assignee_email': assignee_email,
                           'start_date': start_date, 'due_date': due_date})
        if self.raise_with is not None:
            raise self.raise_with
        return self.results.pop(0)


def _created(number='42', issue_id='9001', project_id=77):
    return (True, {'number': number, 'url': f'https://gitlab.example/g/p/-/issues/{number}',
                   'issue_id': issue_id, 'project_id': project_id})


class _CreateCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db, User
        self.db = db
        self.admin = User(id='intg02-admin', name='Admin', email='intg02-admin@example.com')
        self.admin.role = 'admin'
        db.session.add(self.admin)
        db.session.commit()
        # The finding page offers "Create issue" only with a tracker token; the tracker itself is patched.
        token_patch = patch.dict(os.environ, {'GITLAB_API_TOKEN': 'test-gitlab-token'})
        token_patch.start()
        self.addCleanup(token_patch.stop)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def finding(self, title='SQLi in login', active=True):
        """A finding in this test's one project (built on first use); its id."""
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        db = self.db
        if getattr(self, '_test_id', None) is None:
            portfolio = NativeProduct(name='intg02 portfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='intg02-project', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='env', product_id=project.id)
            db.session.add(env)
            db.session.flush()
            tool = NativeScanTool(name='intg02 tool')
            db.session.add(tool)
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.flush()
            # INTG-05 part A (K16 a): the administrator no longer types a target; `g/p` is the project's own (a
            # legacy project mapping, which the bridge offers until the project has a binding).
            from models.dashboard import ProjectMapping
            db.session.add(ProjectMapping(product_name='intg02-project', gitlab_path='g/p'))
            db.session.flush()
            self._test_id = test.id
            self.project_id = project.id
        finding = NativeFinding(test_id=self._test_id, title=title, severity='High', date=date.today(),
                                active=active, verified=False)
        db.session.add(finding)
        db.session.commit()
        return finding.id

    def claim(self, finding_id, age=timedelta(0), tracker_type='gitlab', project_ref='g/p'):
        """A `creating` row `age` old, as a request that is still running (or crashed) left it."""
        from models.dashboard import IssueLink, LINK_CREATING
        link = IssueLink(finding_id=finding_id, tracker_type=tracker_type, tracker_project_ref=project_ref,
                         link_state=LINK_CREATING, status='opened',
                         created_at=datetime.now(timezone.utc).replace(tzinfo=None) - age)
        self.db.session.add(link)
        self.db.session.commit()
        return link.id

    def link(self, finding_id):
        from models.dashboard import IssueLink
        self.db.session.expire_all()
        return self.db.session.query(IssueLink).filter_by(finding_id=finding_id).first()

    def client(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True
        return client

    def post(self, client, finding_id, tracker, **form):
        data = {'tracker_type': 'gitlab', 'project_path': 'g/p', 'title': 'T', 'description': 'B'}
        data.update(form)
        with patch('services.issue_tracker.registry.get_tracker', return_value=tracker):
            return client.post(f'/finding/{finding_id}/issue', data=data)

    @staticmethod
    def flashes(client):
        with client.session_transaction() as sess:
            return [(category, str(message)) for category, message in sess.get('_flashes', [])]

    def audit(self, action, finding_id):
        from models import AuditLog
        return (self.db.session.query(AuditLog).filter_by(action=action, target_id=str(finding_id))
                .order_by(AuditLog.id).all())


class SingleFormTest(_CreateCase):

    def test_the_form_claims_then_creates_then_links(self):
        from services.issue_creation_service import finding_marker
        fid = self.finding()
        tracker = RecordingTracker([_created()])
        client = self.client()

        response = self.post(client, fid, tracker)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(tracker.calls), 1)
        call = tracker.calls[0]
        self.assertEqual((call['project_ref'], call['title']), ('g/p', 'T'))
        # R12: the body carries the finding's stable marker, as an HTML comment on a Markdown tracker.
        self.assertTrue(call['description'].startswith('B'))
        self.assertIn(f'<!-- {finding_marker(fid)} -->', call['description'])
        self.assertEqual(call['labels'], ['Vulnerability', 'Security', 'High', 'Status: Open'])

        link = self.link(fid)
        self.assertTrue(link.is_linked)
        self.assertEqual((link.link_state, link.status), ('linked', 'opened'))
        self.assertEqual((link.issue_number, link.issue_url), ('42', 'https://gitlab.example/g/p/-/issues/42'))
        # R12: the tracker's own ids. `gitlab_project_id` used to be set only for a numeric target: the adapter's
        # result never carried the key the route read.
        self.assertEqual((link.tracker_issue_id, link.gitlab_issue_iid, link.gitlab_project_id), ('9001', 42, 77))
        self.assertEqual(link.gitlab_issue_url, link.issue_url)
        self.assertEqual(link.tracker_project_ref, 'g/p')

        category, message = self.flashes(client)[0]
        self.assertEqual(category, 'success')
        self.assertIn('Issue created', message)
        self.assertIn('#42', message)

        rows = self.audit('issue_create', fid)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0].actor_type, rows[0].user_id), ('human', self.admin.id))
        self.assertIn('#42 in g/p', rows[0].detail)

    def test_a_second_request_for_a_linked_finding_creates_nothing(self):
        fid = self.finding()
        tracker = RecordingTracker([_created(), _created('43')])
        first, second = self.client(), self.client()

        self.post(first, fid, tracker)
        response = self.post(second, fid, tracker)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(tracker.calls), 1)
        from models.dashboard import IssueLink
        self.assertEqual(self.db.session.query(IssueLink).filter_by(finding_id=fid).count(), 1)
        category, message = self.flashes(second)[0]
        self.assertEqual(category, 'info')
        self.assertIn('already linked', message)
        self.assertIn('#42', message)

    def test_a_fresh_claim_answers_being_created_without_a_tracker_call(self):
        """Another request holds the claim (its tracker call is in flight): this one is told so. Before the claim
        both would have created, and this one would have died on the unique index (H9)."""
        fid = self.finding()
        claim_id = self.claim(fid, age=timedelta(seconds=30))
        tracker = RecordingTracker([_created()])
        client = self.client()

        response = self.post(client, fid, tracker)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(tracker.calls, [])
        link = self.link(fid)
        self.assertEqual((link.id, link.link_state), (claim_id, 'creating'))
        category, message = self.flashes(client)[0]
        self.assertEqual(category, 'info')
        self.assertIn('already being created', message)

    def test_a_refusal_releases_the_claim_and_flashes_the_adapters_sentence(self):
        fid = self.finding()
        tracker = RecordingTracker([(False, {'error': 'GitLab returned HTTP 422 (reference 0123456789ab).'})])
        client = self.client()

        with self.assertLogs('services.issue_creation_service', level='ERROR'):
            response = self.post(client, fid, tracker)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(tracker.calls), 1)
        self.assertIsNone(self.link(fid), 'a refused creation leaves no row: the finding is free to try again')
        category, message = self.flashes(client)[0]
        self.assertEqual(category, 'danger')
        self.assertIn('Failed to create issue: GitLab returned HTTP 422 (reference 0123456789ab).', message)

    def test_an_exception_releases_the_claim_and_flashes_a_reference_not_the_text(self):
        fid = self.finding()
        tracker = RecordingTracker(raise_with=RuntimeError(SECRET_TEXT))
        client = self.client()

        with self.assertLogs('utils.errors', level='ERROR') as logs:
            response = self.post(client, fid, tracker)

        self.assertEqual(response.status_code, 302)
        self.assertIsNone(self.link(fid))
        category, message = self.flashes(client)[0]
        self.assertEqual(category, 'danger')
        self.assertNotIn(SECRET_TEXT, message)
        self.assertRegex(message, r'Issue tracker error\. \(correlation ID: [0-9a-f]{12}\)')
        self.assertTrue(any(SECRET_TEXT in line for line in logs.output), 'the exception goes to the log')

    def test_a_closed_finding_gets_no_claim(self):
        fid = self.finding(active=False)
        tracker = RecordingTracker([_created()])
        client = self.client()

        self.post(client, fid, tracker)

        self.assertEqual(tracker.calls, [])
        self.assertIsNone(self.link(fid))
        category, message = self.flashes(client)[0]
        self.assertEqual(category, 'warning')
        self.assertIn('already closed', message)

    def test_a_missing_target_is_refused_before_any_claim(self):
        fid = self.finding()
        tracker = RecordingTracker([_created()])
        client = self.client()
        self.post(client, fid, tracker, project_path='')
        self.assertEqual(tracker.calls, [])
        self.assertIsNone(self.link(fid))
        self.assertEqual(self.flashes(client)[0][0], 'danger')


class BulkPathTest(_CreateCase):

    def test_the_bulk_action_goes_through_the_same_function(self):
        """One tracker call per free finding; a finding under a fresh claim and a linked one are skipped without
        a call; the link and its audit row (bulk detail, human actor) commit together."""
        from services.issue_creation_service import finding_marker
        from services.issue_sync_service import bulk_create_issues
        from models.dashboard import IssueLink
        from utils.audit import human_actor
        free = self.finding('free')
        claimed = self.finding('claimed')
        linked = self.finding('linked')
        claim_id = self.claim(claimed, age=timedelta(seconds=5))
        self.db.session.add(IssueLink(finding_id=linked, tracker_type='gitlab', status='opened',
                                      issue_number='1', tracker_project_ref='g/p'))
        self.db.session.commit()
        tracker = RecordingTracker([_created('50', '5000')])

        with patch('services.issue_tracker.registry.get_tracker', return_value=tracker):
            bulk_create_issues(self.app, [free, claimed, linked], 'g/p', 'gitlab', 'http://dash.local',
                               actor=human_actor(self.admin))

        self.assertEqual(len(tracker.calls), 1)
        call = tracker.calls[0]
        self.assertEqual(call['title'], 'free')
        self.assertIn('**Dashboard:** http://dash.local/finding/', call['description'])
        self.assertIn(f'<!-- {finding_marker(free)} -->', call['description'])

        self.assertEqual((self.link(free).link_state, self.link(free).issue_number, self.link(free).tracker_issue_id),
                         ('linked', '50', '5000'))
        self.assertEqual((self.link(claimed).id, self.link(claimed).link_state), (claim_id, 'creating'))
        self.assertEqual(self.link(linked).issue_number, '1')

        rows = self.audit('issue_create', free)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0].actor_type, rows[0].user_id), ('human', self.admin.id))
        self.assertIn('(bulk, async)', rows[0].detail)
        self.assertEqual(self.audit('issue_create', claimed), [])

    def test_a_bulk_failure_releases_its_claim_and_the_batch_goes_on(self):
        from services.issue_sync_service import bulk_create_issues
        first, second, third = self.finding('one'), self.finding('two'), self.finding('three')
        tracker = RecordingTracker([_created('1'), (False, {'error': 'refused'}), _created('3')])

        with patch('services.issue_tracker.registry.get_tracker', return_value=tracker):
            bulk_create_issues(self.app, [first, second, third], 'g/p', 'gitlab', '')

        self.assertEqual(len(tracker.calls), 3)
        self.assertEqual(self.link(first).issue_number, '1')
        self.assertIsNone(self.link(second))
        self.assertEqual(self.link(third).issue_number, '3')


class ClaimReadersTest(_CreateCase):
    """A `creating` row is a claim, not a linked issue: nothing that lists or syncs issues sees one."""

    CREATE_BUTTON = 'data-bs-target="#createIssueModal"'

    def test_the_finding_page_says_creating_for_a_fresh_claim(self):
        fid = self.finding()
        self.claim(fid, age=timedelta(seconds=10))
        page = self.client().get(f'/finding/{fid}').get_data(as_text=True)
        self.assertIn('Creating issue', page)
        self.assertNotIn('Issue #?', page)
        self.assertNotIn(self.CREATE_BUTTON, page)

    def test_the_finding_page_offers_the_form_over_a_stale_claim(self):
        """A stale claim is a creation that crashed. The page shows "Create issue" and the form settles the claim
        when the person clicks -- nobody waits twenty minutes for the sweep."""
        fid = self.finding()
        self.claim(fid, age=timedelta(minutes=11))
        page = self.client().get(f'/finding/{fid}').get_data(as_text=True)
        self.assertNotIn('Creating issue', page)
        self.assertIn(self.CREATE_BUTTON, page)

    def test_the_issue_lists_skip_a_claim(self):
        from models.dashboard import IssueLink
        claimed = self.finding('claimed-title')
        linked = self.finding('linked-title')
        self.claim(claimed)
        self.db.session.add(IssueLink(finding_id=linked, tracker_type='gitlab', status='opened',
                                      issue_number='8', tracker_project_ref='g/p',
                                      issue_url='https://gitlab.example/g/p/-/issues/8'))
        self.db.session.commit()
        client = self.client()
        report = client.get('/reports/issues').get_data(as_text=True)
        self.assertIn('linked-title', report)
        self.assertNotIn('claimed-title', report)
        # The project page lists the claimed finding among its findings, as it should; its Linked Issues table
        # must not show the claim, which would render as "#?" (no number yet).
        page = client.get(f'/project/{self.project_id}').get_data(as_text=True)
        self.assertIn('#8', page)
        self.assertNotIn('#?', page)

    def test_the_sync_trigger_and_the_sync_ignore_a_claim(self):
        from services.issue_sync_service import SYNC_SKIPPED, sync_single_finding
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.claim(fid)
        self.assertFalse(trigger_finding_sync(fid))
        self.assertEqual(sync_single_finding(self.app, fid), SYNC_SKIPPED)

    def test_a_row_from_before_the_migration_reads_as_linked(self):
        """Migration 187's default: every row written before the claim existed was written after its tracker
        call. An ORM insert that names no state gets the same."""
        from models.dashboard import IssueLink
        from sqlalchemy import text
        fid = self.finding()
        self.db.session.execute(text(
            "INSERT INTO issue_link (finding_id, tracker_type, issue_number, tracker_project_ref, status) "
            "VALUES (:fid, 'gitlab', '3', 'g/p', 'opened')"), {'fid': fid})
        self.db.session.commit()
        link = self.link(fid)
        self.assertEqual((link.link_state, link.is_linked, link.tracker_issue_id), ('linked', True, None))
        other = self.finding('other')
        self.db.session.add(IssueLink(finding_id=other, tracker_type='gitlab', status='opened', issue_number='4'))
        self.db.session.commit()
        self.assertTrue(self.link(other).is_linked)


if __name__ == '__main__':
    unittest.main()
