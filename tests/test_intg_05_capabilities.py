"""INTG-05 part E: what a tracker can do is one table (plan §3.6, §7 item 8).

- Each adapter's `capabilities` is the §3.6 table's column, exactly (Jira's `close_reason` since INTG-06 part A: the
  close reason picks the `resolution`).
- The `SUPPORTS_*` flags the delivery, the creation and the sweep read are derived from `capabilities`, on the class
  and on an instance; no adapter sets one of its own.
- `issue_delivery_service.supports_due_date` and `issue_drift_service._reads_back` answer from the table, asked of the
  class (no token, no setting is read).
- `registry.SUPPORTED_TRACKERS` is the provider table's trackers, and `detect_tracker_type` is gone (no caller).
- The finding page's issue card says what the linked issue's tracker cannot do: "the due date is not sent" without
  `due_date`, "reopen by hand" without `reopen`; nothing for a tracker that can.
"""
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

#: Plan §3.6, column by column.
TABLE = {
    # INTG-09 part A1/A2: `batch_read` (GitLab's `iids[]`, Jira's `bulkfetch` / `key in` search, Azure's
    # `workitemsbatch`) and `since_read` (GitHub's listing by update time) are the tracker poll's change lane.
    'gitlab': {'reopen', 'due_date', 'labels', 'assignee', 'confidential', 'read_back', 'marker_lookup', 'batch_read'},
    'github': {'reopen', 'close_reason', 'labels', 'assignee', 'read_back', 'marker_lookup', 'since_read'},
    'jira': {'reopen', 'close_reason', 'due_date', 'labels', 'assignee', 'security_level', 'issue_type', 'priority',
             'remote_link', 'read_back', 'marker_lookup', 'batch_read'},
    'azure_devops': {'reopen', 'labels', 'area_path', 'issue_type', 'priority', 'remote_link', 'read_back',
                     'marker_lookup', 'batch_read'},
}
#: The flags and the capability each one is derived from.
FLAGS = {'SUPPORTS_MARKER_LOOKUP': 'marker_lookup', 'SUPPORTS_DUE_DATE': 'due_date', 'SUPPORTS_READ_BACK': 'read_back'}


class TableTest(unittest.TestCase):

    def test_every_adapter_has_its_column_of_the_table(self):
        from services.issue_tracker.registry import tracker_class
        for tracker_type, expected in TABLE.items():
            with self.subTest(tracker_type=tracker_type):
                self.assertEqual(tracker_class(tracker_type).capabilities, frozenset(expected))

    def test_the_flags_come_from_the_capabilities_on_the_class_and_on_an_instance(self):
        from services.issue_tracker.base import BaseIssueTrackerService
        from services.issue_tracker.registry import tracker_class
        for tracker_type in TABLE:
            cls = tracker_class(tracker_type)
            for flag, capability in FLAGS.items():
                with self.subTest(tracker_type=tracker_type, flag=flag):
                    self.assertIs(getattr(cls, flag), capability in TABLE[tracker_type])
                    self.assertNotIn(flag, vars(cls), 'an adapter sets no flag of its own')
        for flag in FLAGS:
            self.assertIs(getattr(BaseIssueTrackerService, flag), False)

        class Narrow(BaseIssueTrackerService):
            capabilities = frozenset({'due_date'})
            create_issue = close_issue = add_comment = build_issue_url = None

        tracker = Narrow()
        self.assertIs(tracker.SUPPORTS_DUE_DATE, True)
        self.assertIs(tracker.SUPPORTS_READ_BACK, False)
        # A test's stand-in may still set a flag on itself.
        tracker.SUPPORTS_READ_BACK = True
        self.assertIs(tracker.SUPPORTS_READ_BACK, True)

    def test_supports_due_date_and_reads_back_answer_from_the_table(self):
        from services.issue_delivery_service import supports_due_date
        from services.issue_drift_service import _reads_back
        for tracker_type, expected in TABLE.items():
            with self.subTest(tracker_type=tracker_type):
                self.assertIs(supports_due_date(tracker_type), 'due_date' in expected)
                self.assertIs(_reads_back(tracker_type), 'read_back' in expected)
        self.assertIs(supports_due_date(None), True, 'no type is GitLab')
        self.assertIs(supports_due_date('bitbucket'), False)
        self.assertIs(_reads_back('nope'), False)

    def test_the_capability_question_reads_no_setting(self):
        from services.issue_tracker import registry
        with patch('services.settings_service.SettingsService.get', side_effect=AssertionError('read a setting')):
            self.assertEqual(registry.capabilities_of('jira'), frozenset(TABLE['jira']))
            self.assertEqual(registry.capabilities_of('bitbucket'), frozenset())
            self.assertEqual(registry.capabilities_of(None), frozenset(TABLE['gitlab']))


class RegistryTest(unittest.TestCase):

    def test_the_supported_trackers_are_the_provider_tables(self):
        from services.integrations.providers import PROVIDERS
        from services.issue_tracker import registry
        self.assertEqual(registry.SUPPORTED_TRACKERS, ['gitlab', 'github', 'jira', 'azure_devops'])
        self.assertEqual(registry.SUPPORTED_TRACKERS, [name for name, spec in PROVIDERS.items() if spec.tracker_class])
        for name in registry.SUPPORTED_TRACKERS:
            with self.subTest(name=name):
                cls = registry.tracker_class(name)
                self.assertEqual(f'{cls.__module__}.{cls.__name__}', PROVIDERS[name].tracker_class)
        with self.assertRaises(ValueError):
            registry.tracker_class('bitbucket')

    def test_detect_tracker_type_is_gone(self):
        from services.issue_tracker import registry
        self.assertFalse(hasattr(registry, 'detect_tracker_type'))


class FindingPageNotesTest(unittest.TestCase):
    """The issue card on the finding page, for a linked issue on each tracker."""

    def setUp(self):
        from tests import pg_support
        from app import create_app
        from models import User, db
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.addCleanup(db.drop_all)
        self.addCleanup(db.session.remove)
        admin = User(id='admin-caps', name='Admin', email='admin@caps.test')
        admin.role = 'admin'
        db.session.add(admin)
        portfolio = NativeProduct(name='Caps Portfolio')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name='caps-api', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(product_id=project.id, name='Tag Release')
        db.session.add(env)
        db.session.flush()
        tool = NativeScanTool(name='Trivy Scan')
        db.session.add(tool)
        db.session.flush()
        self.test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='Trivy Scan',
                                   scan_date=date.today())
        db.session.add(self.test_obj)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(admin.id)
            sess['_fresh'] = True

    def page(self, tracker_type, *, sla=True):
        from models import db
        from models.dashboard import IssueLink
        from models.native import NativeFinding
        finding = NativeFinding(test_id=self.test_obj.id, title='CVE-2026-1000 in openssl', severity='High',
                                date=date.today() - timedelta(days=5), active=True, false_p=False, duplicate=False,
                                out_of_scope=False, risk_accepted=False, component_name='openssl',
                                component_version='3.0.1',
                                sla_expiration_date=(date.today() + timedelta(days=20)) if sla else None)
        db.session.add(finding)
        db.session.commit()
        db.session.add(IssueLink(finding_id=finding.id, tracker_type=tracker_type, issue_number='7',
                                 tracker_project_ref='grp/app', issue_url='https://tracker.example/i/7',
                                 status='opened', link_state='linked'))
        db.session.commit()
        response = self.client.get(f'/finding/{finding.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_a_tracker_without_due_dates_says_so(self):
        for tracker_type, label in (('github', 'GitHub'), ('azure_devops', 'Azure DevOps')):
            with self.subTest(tracker_type=tracker_type):
                html = self.page(tracker_type)
                self.assertIn('data-issue-capability="due_date"', html)
                self.assertIn(f'The due date is not sent to {label}', html)
                self.assertNotIn('data-issue-capability="reopen"', html)

    def test_a_tracker_with_due_dates_and_reopen_has_no_note(self):
        for tracker_type in ('gitlab', 'jira'):
            with self.subTest(tracker_type=tracker_type):
                html = self.page(tracker_type)
                self.assertNotIn('data-issue-capability=', html)
                self.assertNotIn('id="issue-link-health"', html)

    def test_no_due_date_note_for_a_finding_without_a_due_date(self):
        self.assertNotIn('data-issue-capability="due_date"', self.page('github', sla=False))

    def test_a_tracker_without_reopen_says_reopen_by_hand(self):
        from services.issue_tracker.github import GitHubTrackerService
        with patch.object(GitHubTrackerService, 'capabilities', frozenset({'labels', 'read_back'})):
            html = self.page('github')
        self.assertIn('data-issue-capability="reopen"', html)
        self.assertIn('GitHub cannot reopen this issue from here; reopen it by hand.', html)


if __name__ == '__main__':
    unittest.main()
