"""
Tests for async bulk issue creation (services/issue_sync_service.py::bulk_create_issues)
and the /projects/bulk route's create_issue dispatch (routes/projects.py::bulk_action).

Covers the optimization that moved GitLab/tracker issue creation for bulk actions
out of the request thread and into a background thread, so a large selection can't
block the HTTP request for tens of seconds (one tracker HTTP call per finding).
"""
import json
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _make_hierarchy(db):
    from models.native import (
        NativeProduct, NativeProject, NativeEngagement,
        NativeEnvironment, NativeScanTool, NativeTest,
    )
    pt = NativeProduct(name="Type A")
    db.session.add(pt); db.session.flush()
    prod = NativeProject(name="Prod A", prod_type_id=pt.id)
    db.session.add(prod); db.session.flush()
    proj = NativeEngagement(name="Proj A", product_id=prod.id)
    db.session.add(proj); db.session.flush()
    env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id)
    db.session.add(env); db.session.flush()
    tool = NativeScanTool(name="Trivy Scan")
    db.session.add(tool); db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test); db.session.flush()
    # INTG-05 part A (K16 a): nobody types a target any more, an administrator included, so the target these tests
    # post is the project's own (a legacy project mapping, which the bridge offers until the project has a binding).
    from models.dashboard import ProjectMapping
    db.session.add(ProjectMapping(product_name="Prod A", gitlab_path="group/project")); db.session.flush()
    return test


def _make_finding(db, test_id, title="CVE-Finding", severity="High"):
    from models.native import NativeFinding
    f = NativeFinding(test_id=test_id, title=title, severity=severity, date=date.today())
    db.session.add(f); db.session.flush()
    return f

from tests import pg_support


class _FakeTracker:
    """Records calls and returns a canned success/failure per invocation index."""

    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def create_issue(self, project_path, title, description, labels=None, assignee_email=None, start_date=None, due_date=None):
        self.calls.append({'project_path': project_path, 'title': title, 'description': description, 'start_date': start_date, 'due_date': due_date})
        return self.results.pop(0)


class BulkIssueCreationTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

        from models.native import NativeAppUser
        from models import User
        self.user = User(id="testuser", name="Test User", email="test@test.com")
        self.user.role = "admin"
        self.db.session.add(self.user)
        self.db.session.flush()
        native_user = NativeAppUser(email="test@test.com", first_name="Test", last_name="User",
                                    username="testuser")
        self.db.session.add(native_user)
        self.db.session.commit()

        # TEST-ENV: the bulk route and ActionCapabilityService refuse to create
        # issues without a GitLab token. These tests used to pass only where the
        # developer's .env held a real GITLAB_API_TOKEN; the suite no longer
        # reads .env, so the test supplies its own fake one. The tracker itself
        # is patched in each test, so the token never reaches a network.
        token_patch = patch.dict(os.environ, {'GITLAB_API_TOKEN': 'test-gitlab-token'})
        token_patch.start()
        self.addCleanup(token_patch.stop)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.user.id)
            sess["_fresh"] = True

    # -----------------------------------------------------------------------
    # services/issue_sync_service.py::bulk_create_issues — core logic
    # -----------------------------------------------------------------------

    def test_bulk_create_issues_creates_link_and_audit_log_on_success(self):
        from services.issue_sync_service import bulk_create_issues
        from models import IssueLink, AuditLog

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, title="SQLi in login")
        self.db.session.commit()

        fake_tracker = _FakeTracker([(True, {'number': '42', 'url': 'https://gitlab.example/issues/42'})])
        from utils.audit import human_actor
        with patch('services.issue_tracker.registry.get_tracker', return_value=fake_tracker):
            bulk_create_issues(
                self.app, [f.id], 'group/project', 'gitlab', 'http://dashboard.local',
                actor=human_actor(self.user),
            )

        link = self.db.session.query(IssueLink).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(link)
        self.assertEqual(link.issue_number, '42')
        self.assertEqual(link.status, 'opened')

        audit = self.db.session.query(AuditLog).filter_by(action='issue_create', target_id=str(f.id)).first()
        self.assertIsNotNone(audit)
        # AUDIT-09: the person who asked, not an 'anonymous' row rebuilt from strings.
        self.assertEqual((audit.actor_type, audit.user_id, audit.user_email, audit.user_role),
                         ('human', str(self.user.id), self.user.email, self.user.role))
        self.assertIn('42', audit.detail)

        # Description sent to the tracker should carry the finding's real title.
        self.assertEqual(len(fake_tracker.calls), 1)
        self.assertIn("SQLi in login", fake_tracker.calls[0]['description'])

    def test_bulk_create_issues_isolates_per_finding_failures(self):
        """One finding failing tracker.create_issue must not stop the rest of the batch."""
        from services.issue_sync_service import bulk_create_issues
        from models import IssueLink

        test = _make_hierarchy(self.db)
        f1 = _make_finding(self.db, test.id, title="F1")
        f2 = _make_finding(self.db, test.id, title="F2")
        f3 = _make_finding(self.db, test.id, title="F3")
        self.db.session.commit()

        fake_tracker = _FakeTracker([
            (True, {'number': '1', 'url': 'https://gitlab.example/issues/1'}),
            (False, {'error': 'GitLab 500'}),
            (True, {'number': '3', 'url': 'https://gitlab.example/issues/3'}),
        ])
        with patch('services.issue_tracker.registry.get_tracker', return_value=fake_tracker):
            bulk_create_issues(
                self.app, [f1.id, f2.id, f3.id], 'group/project', 'gitlab', 'http://dashboard.local',
            )

        linked_ids = {row.finding_id for row in self.db.session.query(IssueLink).all()}
        self.assertEqual(linked_ids, {f1.id, f3.id})
        self.assertEqual(len(fake_tracker.calls), 3)

    def test_bulk_create_issues_skips_already_linked_finding(self):
        """A race: another request links the finding between the route's
        synchronous pre-filter and this background job actually running."""
        from services.issue_sync_service import bulk_create_issues
        from models import IssueLink

        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        self.db.session.add(IssueLink(finding_id=f.id, tracker_type='gitlab', status='opened',
                                       issue_number='99', tracker_project_ref='group/project'))
        self.db.session.commit()

        fake_tracker = _FakeTracker([])  # should never be called
        with patch('services.issue_tracker.registry.get_tracker', return_value=fake_tracker):
            bulk_create_issues(self.app, [f.id], 'group/project', 'gitlab', 'http://dashboard.local')

        self.assertEqual(len(fake_tracker.calls), 0)
        self.assertEqual(self.db.session.query(IssueLink).filter_by(finding_id=f.id).count(), 1)

    # -----------------------------------------------------------------------
    # routes/projects.py::bulk_action — create_issue dispatch
    # -----------------------------------------------------------------------

    # INTG-02 part B: the route stages one `issue_create` obligation per finding in the outbox (the minute job
    # delivers them through create_issue_for_finding) and starts no thread; `bulk_create_issues` is no longer
    # called from it. These tests read what the route queued.

    def _queued(self):
        """The creation obligations the route staged, in order: (finding id, payload)."""
        from models.native import NativeLifecycleOutbox
        from services.issue_delivery_service import EVENT_CREATE
        self.db.session.expire_all()
        rows = (self.db.session.query(NativeLifecycleOutbox).filter_by(event_type=EVENT_CREATE)
                .order_by(NativeLifecycleOutbox.id).all())
        return [(row.aggregate_id, json.loads(row.payload_json)) for row in rows]

    def test_bulk_action_create_issue_queues_the_creations_and_starts_no_thread(self):
        """The route must not call the tracker directly: it queues one obligation per finding, with the person who
        asked, and returns at once."""
        self._login()
        test = _make_hierarchy(self.db)
        f1 = _make_finding(self.db, test.id)
        f2 = _make_finding(self.db, test.id)

        with patch('services.issue_sync_service.bulk_create_issues') as mock_bulk, \
                patch('threading.Thread') as thread:
            resp = self.client.post("/projects/bulk", data={
                "action": "create_issue",
                "finding_ids": json.dumps([f1.id, f2.id]),
                "project_path": "group/project",
            }, follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        mock_bulk.assert_not_called()
        thread.assert_not_called()
        queued = self._queued()
        self.assertEqual(sorted(fid for fid, _payload in queued), sorted([f1.id, f2.id]))
        for fid, payload in queued:
            self.assertEqual((payload['finding_id'], payload['project_ref'], payload['tracker_type']),
                             (fid, 'group/project', 'gitlab'))
            # AUDIT-09: the route hands the delivery the person who asked.
            self.assertEqual((payload['actor']['actor_type'], payload['actor']['user_id']),
                             ('human', str(self.user.id)))

    def test_bulk_action_create_issue_skips_already_linked_without_calling_tracker(self):
        self._login()
        test = _make_hierarchy(self.db)
        f1 = _make_finding(self.db, test.id)
        f2 = _make_finding(self.db, test.id)

        from models import IssueLink
        self.db.session.add(IssueLink(finding_id=f1.id, tracker_type='gitlab', status='opened',
                                       issue_number='7', tracker_project_ref='group/project'))
        self.db.session.commit()

        resp = self.client.post("/projects/bulk", data={
            "action": "create_issue",
            "finding_ids": json.dumps([f1.id, f2.id]),
            "project_path": "group/project",
        }, follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        # Only the not-yet-linked finding is queued for creation.
        self.assertEqual([fid for fid, _payload in self._queued()], [f2.id])

    def test_bulk_action_create_issue_all_already_linked_queues_nothing(self):
        self._login()
        test = _make_hierarchy(self.db)
        f1 = _make_finding(self.db, test.id)

        from models import IssueLink
        self.db.session.add(IssueLink(finding_id=f1.id, tracker_type='gitlab', status='opened',
                                       issue_number='7', tracker_project_ref='group/project'))
        self.db.session.commit()

        resp = self.client.post("/projects/bulk", data={
            "action": "create_issue",
            "finding_ids": json.dumps([f1.id]),
            "project_path": "group/project",
        }, follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self._queued(), [])

    def test_bulk_action_create_issue_skips_closed_findings(self):
        """A closed finding is already fixed (or ruled out) — no ticket to open."""
        self._login()
        test = _make_hierarchy(self.db)
        open_f = _make_finding(self.db, test.id, title="Still open")
        closed_f = _make_finding(self.db, test.id, title="Already fixed")
        closed_f.active = False
        self.db.session.commit()

        resp = self.client.post("/projects/bulk", data={
            "action": "create_issue",
            "finding_ids": json.dumps([open_f.id, closed_f.id]),
            "project_path": "group/project",
        }, follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        self.assertEqual([fid for fid, _payload in self._queued()], [open_f.id])

    def test_bulk_action_create_issue_all_closed_queues_nothing(self):
        self._login()
        test = _make_hierarchy(self.db)
        f1 = _make_finding(self.db, test.id)
        f1.active = False
        self.db.session.commit()

        resp = self.client.post("/projects/bulk", data={
            "action": "create_issue",
            "finding_ids": json.dumps([f1.id]),
            "project_path": "group/project",
        }, follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self._queued(), [])

    def test_bulk_action_create_issue_requires_project_path(self):
        self._login()
        test = _make_hierarchy(self.db)
        f1 = _make_finding(self.db, test.id)

        resp = self.client.post("/projects/bulk", data={
            "action": "create_issue",
            "finding_ids": json.dumps([f1.id]),
        }, follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self._queued(), [])

    def test_bulk_create_issues_without_an_actor_is_the_system_not_anonymous(self):
        """AUDIT-09: a caller that names nobody gets a named system actor, never an 'anonymous' row."""
        from services.issue_sync_service import bulk_create_issues
        from models import AuditLog
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, title="No actor")
        self.db.session.commit()
        fake_tracker = _FakeTracker([(True, {'number': '7', 'url': 'https://gitlab.example/issues/7'})])
        with patch('services.issue_tracker.registry.get_tracker', return_value=fake_tracker):
            bulk_create_issues(self.app, [f.id], 'group/project', 'gitlab', 'http://dashboard.local')
        audit = self.db.session.query(AuditLog).filter_by(action='issue_create', target_id=str(f.id)).one()
        self.assertEqual((audit.actor_type, audit.user_name), ('system', 'Bulk issue creation'))


if __name__ == '__main__':
    unittest.main()
