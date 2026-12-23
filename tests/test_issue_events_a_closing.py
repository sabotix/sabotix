"""ISSUE-EVENTS-01 part A: a linked issue is owed its sync on every path that closes or reopens its finding.

The import stages `issue_sync` / `issue_group_sync` obligations for the linked findings it closes (close-old) or
reactivates, in its own transaction: they commit with the import whatever the Project's scan notification switch says
or whether the notification could be scheduled at all, and a rolled-back import leaves none. The awaiting-fix
acceptance, its "covered elsewhere" restore and its reopen stage one in the transaction of their own change. The
notification pipeline has no issue sync any more. Real database; no tracker is called (the rows are only staged).
"""
import io
import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

TRIVY_TWO = (
    '{"SchemaVersion":2,"ArtifactName":"app:v1","Results":[{"Target":"package-lock.json",'
    '"Vulnerabilities":['
    '{"VulnerabilityID":"CVE-2026-0001","PkgName":"lodash","InstalledVersion":"4.17.15",'
    '"Severity":"HIGH","Description":"vuln one"},'
    '{"VulnerabilityID":"CVE-2026-0002","PkgName":"express","InstalledVersion":"4.17.0",'
    '"Severity":"MEDIUM","Description":"vuln two"}]}]}'
).encode()

TRIVY_ONE = (
    '{"SchemaVersion":2,"ArtifactName":"app:v2","Results":[{"Target":"package-lock.json",'
    '"Vulnerabilities":['
    '{"VulnerabilityID":"CVE-2026-0001","PkgName":"lodash","InstalledVersion":"4.17.15",'
    '"Severity":"HIGH","Description":"vuln one"}]}]}'
).encode()

TRIVY_NONE = b'{"SchemaVersion":2,"ArtifactName":"app:v3","Results":[]}'


class ClosingCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool
        portfolio = NativeProduct(name='Type EVA')
        self.db.session.add(portfolio)
        self.db.session.flush()
        self.project = NativeProject(name='Prod EVA', prod_type_id=portfolio.id)
        self.db.session.add(self.project)
        self.db.session.flush()
        self.db.session.add(NativeEnvironment(name='dev', product_id=self.project.id))
        self.db.session.add(NativeScanTool(name='Trivy Scan'))
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers ----------------------------------------------------------------------------------------------------

    def run_import(self, payload, build_id, *, reimport=True, notification_raises=True):
        """An import of `payload`. The scan notification is made to fail by default: closing must not need it."""
        from services.import_service import ImportService
        service = ImportService(self.db.session)
        call = service.reimport_scan if reimport else service.import_scan
        schedule = patch('services.notification_service.NotificationService.schedule_scan_notification',
                         side_effect=RuntimeError('notifications are off') if notification_raises else None)
        with schedule, patch('services.ai_review_service.trigger_batch_ai_review'), \
                patch('services.no_fix_auto_ra_service.trigger_no_fix_check'):
            kwargs = dict(file_obj=io.BytesIO(payload), filename='trivy.json', product_name='Prod EVA',
                          project_name='dev', environment_name='dev', scan_type='Trivy Scan', branch_tag='main',
                          build_id=build_id, commit_hash='a' * 40)
            if reimport:
                kwargs['close_old_findings'] = True
            return call(**kwargs)

    def finding(self, package):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return (self.db.session.query(NativeFinding).filter(NativeFinding.component_name == package).one())

    def link(self, finding_id):
        from models.dashboard import IssueLink, LINK_LINKED
        self.db.session.add(IssueLink(finding_id=finding_id, tracker_type='gitlab', issue_number='7',
                                      tracker_project_ref='grp/app', status='opened', link_state=LINK_LINKED))
        self.db.session.commit()

    def group_with(self, *finding_ids):
        """An SCA group (open) with these members and a linked group issue: the group id."""
        from models.dashboard import IssueLink, LINK_LINKED
        from models.native import NativeIssueGroup, NativeIssueGroupMember
        group = NativeIssueGroup(project_id=self.project.id, group_key='k' * 8, component_name='lodash',
                                 component_version='4.17.15', member_count=len(finding_ids))
        self.db.session.add(group)
        self.db.session.flush()
        for finding_id in finding_ids:
            self.db.session.add(NativeIssueGroupMember(group_id=group.id, finding_id=finding_id))
        self.db.session.add(IssueLink(group_id=group.id, tracker_type='gitlab', issue_number='9',
                                      tracker_project_ref='grp/app', status='opened', link_state=LINK_LINKED))
        self.db.session.commit()
        return group.id

    def sync_rows(self):
        from models.native import NativeLifecycleOutbox as Outbox
        self.db.session.expire_all()
        return (self.db.session.query(Outbox)
                .filter(Outbox.destination == 'issue_tracker', Outbox.event_type.in_(('issue_sync',
                                                                                      'issue_group_sync')))
                .order_by(Outbox.id).all())

    def staged(self):
        """[(event type, aggregate id)] of the staged syncs."""
        return [(row.event_type, row.aggregate_id) for row in self.sync_rows()]


class ImportStagesSyncsTest(ClosingCase):

    def test_close_old_stages_the_sync_of_a_linked_finding_when_notifications_fail(self):
        first = self.run_import(TRIVY_TWO, '100', reimport=False)
        self.assertEqual(first.status, 'ok')
        lodash, express = self.finding('lodash'), self.finding('express')
        self.link(lodash.id)
        self.link(express.id)
        self.assertEqual(self.staged(), [])

        self.run_import(TRIVY_ONE, '200')

        self.assertFalse(self.finding('express').active)
        self.assertEqual(self.staged(), [('issue_sync', express.id)],
                         'only the closed, linked finding is owed a sync; the seen one is not')
        (row,) = self.sync_rows()
        self.assertEqual(row.status, 'pending')
        self.assertEqual(json.loads(row.payload_json)['finding_id'], express.id)
        self.assertTrue(json.loads(row.payload_json)['reason'].startswith('import #'))

    def test_a_closed_finding_without_a_link_stages_nothing(self):
        self.run_import(TRIVY_TWO, '100', reimport=False)
        self.run_import(TRIVY_ONE, '200')
        self.assertFalse(self.finding('express').active)
        self.assertEqual(self.staged(), [])

    def test_a_reactivated_linked_finding_stages_a_sync(self):
        self.run_import(TRIVY_TWO, '100', reimport=False)
        express = self.finding('express')
        self.link(express.id)
        self.run_import(TRIVY_ONE, '200')
        self.assertEqual(self.staged(), [('issue_sync', express.id)])

        self.run_import(TRIVY_TWO, '300')

        self.assertTrue(self.finding('express').active)
        self.assertEqual(self.staged(), [('issue_sync', express.id), ('issue_sync', express.id)],
                         'the reactivation owes the issue a second sync (its reopen)')

    def test_group_members_stage_one_group_sync(self):
        self.run_import(TRIVY_TWO, '100', reimport=False)
        lodash, express = self.finding('lodash'), self.finding('express')
        group_id = self.group_with(lodash.id, express.id)

        self.run_import(TRIVY_NONE, '200')

        self.assertEqual(self.staged(), [('issue_group_sync', group_id)],
                         'two members closed by one import are one sync of their group')

    def test_a_removed_member_of_a_group_stages_nothing(self):
        from models.native import NativeIssueGroupMember
        from models.native import _now
        self.run_import(TRIVY_TWO, '100', reimport=False)
        express = self.finding('express')
        self.group_with(express.id)
        member = self.db.session.query(NativeIssueGroupMember).one()
        member.removed_at = _now()
        self.db.session.commit()
        self.run_import(TRIVY_ONE, '200')
        self.assertEqual(self.staged(), [])

    def test_a_finding_with_its_own_issue_stages_its_own_sync_not_the_groups(self):
        self.run_import(TRIVY_TWO, '100', reimport=False)
        express = self.finding('express')
        self.link(express.id)
        self.group_with(express.id)
        self.run_import(TRIVY_ONE, '200')
        self.assertEqual(self.staged(), [('issue_sync', express.id)])

    def test_a_rolled_back_import_leaves_no_sync(self):
        from models.native import NativeLifecycleOutbox as Outbox
        self.run_import(TRIVY_TWO, '100', reimport=False)
        express = self.finding('express')
        self.link(express.id)

        seen = {}

        def fail_at_commit(*args, **kwargs):
            seen['staged_before_commit'] = (self.db.session.query(Outbox)
                                            .filter(Outbox.event_type == 'issue_sync').count())
            raise RuntimeError('the commit failed')

        with patch('services.import_service.ImportService._commit_import_with_audit', side_effect=fail_at_commit):
            with self.assertRaises(RuntimeError):
                self.run_import(TRIVY_ONE, '200')
        self.db.session.rollback()

        self.assertEqual(seen['staged_before_commit'], 1, 'the sync was staged in the import transaction')
        self.assertEqual(self.staged(), [], 'a rolled-back import leaves no sync')
        self.assertTrue(self.finding('express').active)

    def test_a_staging_failure_never_fails_the_import(self):
        self.run_import(TRIVY_TWO, '100', reimport=False)
        express = self.finding('express')
        self.link(express.id)
        with patch('services.issue_delivery_service.stage_issue_syncs', side_effect=RuntimeError('boom')):
            imported = self.run_import(TRIVY_ONE, '200')
        self.assertEqual(imported.status, 'ok')
        self.assertFalse(self.finding('express').active)
        self.assertEqual(self.staged(), [])  # the 20-minute sweep finds this link

    def test_the_notification_pipeline_has_no_issue_sync(self):
        from services.notification_service import NotificationService
        self.assertFalse(hasattr(NotificationService, '_sync_linked_issues'))


class StageIssueSyncsTest(ClosingCase):

    def make(self, title, **flags):
        from datetime import date
        from models.native import NativeEnvironment, NativeFinding, NativeScanTool, NativeTest
        if getattr(self, '_test_id', None) is None:
            env = self.db.session.query(NativeEnvironment).one()
            tool = self.db.session.query(NativeScanTool).one()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            self.db.session.add(test)
            self.db.session.commit()
            self._test_id = test.id
        row = NativeFinding(test_id=self._test_id, title=title, severity='High', date=date.today(), active=True,
                            **flags)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def test_the_bulk_stage_is_idempotent_per_call_and_empty_input_is_free(self):
        from services.issue_delivery_service import stage_issue_syncs
        linked, bare = self.make('linked'), self.make('bare')
        self.link(linked)
        self.assertEqual(stage_issue_syncs(self.db.session, [], reason='x'), (0, 0))
        self.assertEqual(stage_issue_syncs(self.db.session, [linked, bare, linked], reason='x'), (1, 0))
        self.db.session.commit()
        self.assertEqual(self.staged(), [('issue_sync', linked)])

    def test_it_never_commits(self):
        from services.issue_delivery_service import stage_issue_syncs
        linked = self.make('linked')
        self.link(linked)
        stage_issue_syncs(self.db.session, [linked], reason='x')
        self.db.session.rollback()
        self.assertEqual(self.staged(), [])


class NoFixStagesSyncsTest(ClosingCase):

    def tracked(self):
        """A finding with a linked issue and its awaiting-fix tracking row."""
        from models.native import NativeNoFixAutoRA
        self.run_import(TRIVY_TWO, '100', reimport=False)
        express = self.finding('express')
        self.link(express.id)
        row = NativeNoFixAutoRA(finding_id=express.id, ecosystem='npm', package_name='express',
                                installed_version='4.17.0')
        self.db.session.add(row)
        self.db.session.commit()
        return express.id, row.id

    def accept(self, row_id):
        from models.native import NativeNoFixAutoRA
        from services import no_fix_auto_ra_service as svc
        row = self.db.session.get(NativeNoFixAutoRA, row_id)
        with patch.object(svc, '_pending_acceptance_ineligibility', return_value=None):
            return svc.create_no_fix_risk_acceptance(self.db.session, row, None)

    def test_the_acceptance_and_its_reopen_each_stage_a_sync(self):
        from models.native import NativeNoFixAutoRA
        from services import no_fix_auto_ra_service as svc
        finding_id, row_id = self.tracked()
        self.assertEqual(self.staged(), [])

        ra = self.accept(row_id)

        self.assertIsNotNone(ra)
        self.assertFalse(self.finding('express').active)
        self.assertEqual(self.staged(), [('issue_sync', finding_id)], 'the acceptance owes the issue its close')
        self.assertEqual(json.loads(self.sync_rows()[0].payload_json)['reason'], 'awaiting-fix acceptance created')

        row = self.db.session.get(NativeNoFixAutoRA, row_id)
        with patch.object(svc, '_announce_retired_acceptance'):
            self.assertTrue(svc.reopen_no_fix_finding(self.db.session, row, None, '5.0.0'))

        self.assertTrue(self.finding('express').active)
        self.assertEqual(self.staged(), [('issue_sync', finding_id), ('issue_sync', finding_id)],
                         'the reopen owes the issue its reopen')

    def test_covered_elsewhere_stages_a_sync(self):
        from models.native import NativeNoFixAutoRA, NativeRiskAcceptance, NativeRiskAcceptanceFinding
        from services import no_fix_auto_ra_service as svc
        finding_id, row_id = self.tracked()
        self.accept(row_id)
        other = NativeRiskAcceptance(name='By a person', proof='x', status='approved')
        self.db.session.add(other)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=other.id, finding_id=finding_id))
        self.db.session.commit()
        before = len(self.staged())

        row = self.db.session.get(NativeNoFixAutoRA, row_id)
        with patch.object(svc, '_announce_retired_acceptance'):
            self.assertFalse(svc.reopen_no_fix_finding(self.db.session, row, None, '5.0.0'))

        self.assertFalse(self.finding('express').active)
        self.assertEqual(len(self.staged()), before + 1)
        self.assertEqual(json.loads(self.sync_rows()[-1].payload_json)['reason'], 'awaiting-fix acceptance ended, covered elsewhere')

    def test_a_finding_without_a_link_stages_nothing(self):
        from models.dashboard import IssueLink
        finding_id, row_id = self.tracked()
        self.db.session.query(IssueLink).delete()
        self.db.session.commit()
        self.accept(row_id)
        self.assertEqual(self.staged(), [])

    def test_a_staging_failure_does_not_lose_the_acceptance(self):
        finding_id, row_id = self.tracked()
        with patch('services.issue_delivery_service.stage_issue_syncs', side_effect=RuntimeError('boom')):
            ra = self.accept(row_id)
        self.assertIsNotNone(ra)
        self.assertFalse(self.finding('express').active)
        self.assertTrue(self.finding('express').risk_accepted)
        self.assertEqual(self.staged(), [])


if __name__ == '__main__':
    unittest.main()
