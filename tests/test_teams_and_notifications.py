import unittest
from unittest.mock import patch, MagicMock
import os
import sys

# Add project root to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app
from models import db, User, NativeTeam
from tests import pg_support


class TestTeamsAndNotifications(unittest.TestCase):
    @patch.dict(os.environ, {
        'FLASK_SECRET_KEY': 'test-secret'
    })
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        
        # Create tables inside app context
        db.create_all()
        
        # Setup Admin User
        self.admin = User(id='admin-user-uuid', name='Admin', email='admin@example.com')
        self.admin.role = 'admin'
        db.session.add(self.admin)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def test_teams_routes_protection(self):
        """Test that administrative route gates respond appropriately."""
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin-user-uuid'
            
        response = self.client.get('/teams')
        self.assertEqual(response.status_code, 200)

    def test_teams_creation_lifecycle(self):
        """Test team mapping functionality."""
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin-user-uuid'
            
        response = self.client.post('/teams', data={
            'name': 'DevSecOps Team',
            'description': 'Core access context'
        }, follow_redirects=True)
        
        self.assertEqual(response.status_code, 200)
        team = db.session.query(NativeTeam).filter_by(name='DevSecOps Team').first()
        self.assertIsNotNone(team)

    def test_notification_scheduling(self):
        """Test that notification service queues records."""
        from datetime import date
        from services.notification_service import NotificationService
        from models import NativePendingNotification
        from models.native import (NativeEnvironment, NativeProject, NativeScanTool,
                                   NativeTest, NativeTestImport)

        # Both arguments are foreign keys: the batch points at `n_product` and
        # its membership row at `n_test_import`. The literals 101 and 2002
        # referenced nothing, so on PostgreSQL the batch was rejected and this
        # test found no pending row at all. SQLite never enforced either.
        project = NativeProject(name='Scheduling Product')
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='dev', product_id=project.id,
                                type='ci_cd', status='active')
        db.session.add(env)
        db.session.flush()
        tool = NativeScanTool(name='Scheduling Tool')
        db.session.add(tool)
        db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id,
                          scan_date=date.today())
        db.session.add(test)
        db.session.flush()
        test_import = NativeTestImport(test_id=test.id)
        db.session.add(test_import)
        db.session.commit()

        NotificationService.schedule_scan_notification(db.session, project.id, test_import.id)
        
        pending = db.session.query(NativePendingNotification).filter_by(
            product_id=project.id).first()
        self.assertIsNotNone(pending)
        self.assertEqual(pending.test_import_ids, [test_import.id])

    def test_resolve_recipients_includes_product_manager_and_technical_contact(self):
        """Test that NotificationService._resolve_recipients resolves Product Manager and Technical Contact."""
        from services.notification_service import NotificationService
        from models import NativeProject, NativeAppUser

        manager = NativeAppUser(username='jane', first_name='Jane', last_name='Doe', email='jane.doe@example.com')
        tech = NativeAppUser(username='ayse', first_name='Ayse', last_name='Yilmaz', email='ayse.yilmaz@example.com')
        db.session.add_all([manager, tech])
        db.session.commit()

        prod = NativeProject(name='Test Prod Recipients', product_manager_id=manager.id, technical_contact_id=tech.id)
        db.session.add(prod)
        db.session.commit()

        recipients = NotificationService._resolve_recipients(db.session, prod)
        self.assertTrue(any(r['email'] == 'jane.doe@example.com' and r['role'] == 'Product Manager' for r in recipients))
        self.assertTrue(any(r['email'] == 'ayse.yilmaz@example.com' and r['role'] == 'Technical Contact' for r in recipients))

    def test_resolve_recipients_combines_role_when_same_person_is_both(self):
        """Regression: recipients_dict is keyed by email, so a technical_contact
        write with the same email as the product_manager used to silently
        overwrite the 'Product Manager' role rather than combining it."""
        from services.notification_service import NotificationService
        from models import NativeProject, NativeAppUser

        user = NativeAppUser(username='jane', first_name='Jane', last_name='Doe', email='jane.doe@example.com')
        db.session.add(user)
        db.session.commit()

        prod = NativeProject(name='Test Prod Dual Role', product_manager_id=user.id, technical_contact_id=user.id)
        db.session.add(prod)
        db.session.commit()

        recipients = NotificationService._resolve_recipients(db.session, prod)
        matching = [r for r in recipients if r['email'] == 'jane.doe@example.com']
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]['role'], 'Product Manager & Technical Contact')

    def _make_scan_fixture(self):
        from models import NativeProject, NativeEngagement, NativeEnvironment, NativeTest, NativeTestImport, NativeScanTool
        from datetime import date

        prod = NativeProject(name='Gather Details Product')
        db.session.add(prod)
        db.session.commit()

        # Post-merge (migration 061), NativeEnvironment.name is backfilled
        # from the engagement's name and is the only name ImportService ever
        # writes for new scans -- CI's separate `environment`/DD_ENV field is
        # logged for debugging but never used to name anything (see
        # ImportService._process_scan). Named identically here to reflect
        # that guarantee; see the "not the environment name" test below for
        # the historical DD_ENV-vs-DD_ENGAGEMENT_NAME bug this replaced.
        proj = NativeEngagement(product_id=prod.id, name='Development')
        db.session.add(proj)
        db.session.commit()

        env = NativeEnvironment(project_id=proj.id, product_id=prod.id, name='Development')
        db.session.add(env)
        db.session.commit()

        tool = NativeScanTool(name='Trivy Scan')
        db.session.add(tool)
        db.session.commit()

        test = NativeTest(
            environment_id=env.id, scan_tool_id=tool.id, scan_date=date(2026, 8, 10),
            branch_tag='dev', build_id='24470'
        )
        db.session.add(test)
        db.session.commit()

        imp = NativeTestImport(test_id=test.id, findings_new=1)
        db.session.add(imp)
        db.session.commit()
        return test, imp

    def _observe(self, test, imported, finding, outcome):
        from models.native import NativeFindingObservation
        db.session.add(NativeFindingObservation(
            test_import_id=imported.id, finding_id=finding.id, test_id=test.id,
            environment_id=test.environment_id, scan_tool_id=test.scan_tool_id,
            outcome=outcome, run_authority='authoritative'))
        db.session.commit()

    def test_gather_scan_details_date_is_not_stringified(self):
        """Regression: scan_info['date'] must stay a real date/datetime object.
        The email template's |utc_to_ist|strftime(...) filter chain crashes
        with `'str' object has no attribute 'strftime'` on a string — which
        is what this used to always produce (.isoformat() / str() either way)."""
        from services.notification_service import NotificationService

        test, imp = self._make_scan_fixture()
        product_id = test.environment.project.product_id

        scan_list = NotificationService._gather_scan_details(db.session, [imp.id], product_id)
        self.assertEqual(len(scan_list), 1)
        self.assertTrue(hasattr(scan_list[0]['scan_info']['date'], 'strftime'))
        self.assertIn('active', scan_list[0]['stats'])
        self.assertIn('critical', scan_list[0]['stats'])
        self.assertIn('high', scan_list[0]['stats'])

    def test_gather_scan_details_date_uses_import_timestamp_not_date_only_scan_date(self):
        """Regression: scan_info['date'] used to be test.scan_date, a date-only
        column with no time component — every notification email showed the
        scan time as 00:00 regardless of when the scan actually ran. It must
        come from the import's own (real datetime) timestamp instead."""
        from services.notification_service import NotificationService
        from utils.helpers import to_utc_aware

        test, imp = self._make_scan_fixture()
        product_id = test.environment.project.product_id

        scan_list = NotificationService._gather_scan_details(db.session, [imp.id], product_id)
        self.assertEqual(scan_list[0]['scan_info']['date'], to_utc_aware(imp.created))

    def test_gather_scan_details_includes_engagement_and_build_id(self):
        """Regression: scan_info['engagement'] was missing entirely and
        'build_id' was written as 'commit' — both rendered blank in the
        email despite the template referencing scan_info.engagement /
        scan_info.build_id directly."""
        from services.notification_service import NotificationService

        test, imp = self._make_scan_fixture()
        product_id = test.environment.project.product_id

        scan_list = NotificationService._gather_scan_details(db.session, [imp.id], product_id)
        info = scan_list[0]['scan_info']
        self.assertEqual(info['build_id'], '24470')

    def test_gather_scan_details_engagement_uses_project_name_not_environment_name(self):
        """Historical regression, now structurally guaranteed rather than a
        live risk: scan_info['engagement'] used to read
        test.environment.project.name (NativeEngagement, CI's
        `engagement_name`/DD_ENGAGEMENT_NAME field) because CI's separate
        `environment`/DD_ENV field occasionally came through stale/wrong
        (old reference emails showed "Engagement: Tag Release", not DD_ENV's
        "Release"). Post-merge (migration 061), NativeEnvironment.name IS the
        engagement name -- ImportService never uses DD_ENV to name anything
        -- so reading test.environment.name directly (as _gather_scan_details
        now does) is exactly as reliable as the old .project.name path, one
        hop shorter, and works for environments created after the merge too
        (which have no .project/.engagement row at all)."""
        from services.notification_service import NotificationService

        test, imp = self._make_scan_fixture()
        product_id = test.environment.project.product_id

        scan_list = NotificationService._gather_scan_details(db.session, [imp.id], product_id)
        info = scan_list[0]['scan_info']
        self.assertEqual(info['engagement'], 'Development')
        self.assertEqual(info['branch'], 'dev')

    def test_gather_scan_details_scopes_findings_to_this_import(self):
        """Regression: 'findings'/'closed_findings' included every finding the
        test has ever accumulated, not just the ones new/closed in THIS
        import — misleading under the email's 'New Critical & High Findings'
        heading for any test with import history."""
        from services.notification_service import NotificationService
        from models import NativeFinding
        from datetime import datetime, timedelta, timezone

        test, imp = self._make_scan_fixture()
        now = datetime.now(timezone.utc)

        new_finding = NativeFinding(
            test_id=test.id, title='New High Vuln', severity='High', active=True,
            created=now
        )
        old_finding = NativeFinding(
            test_id=test.id, title='Old High Vuln From Last Month', severity='High', active=True,
            created=now - timedelta(days=30)
        )
        closed_finding = NativeFinding(
            test_id=test.id, title='Fixed Critical Vuln', severity='Critical', active=False,
            created=now - timedelta(days=30), mitigated=now
        )
        db.session.add_all([new_finding, old_finding, closed_finding])
        db.session.commit()
        self._observe(test, imp, new_finding, 'new')
        self._observe(test, imp, closed_finding, 'closed')
        product_id = test.environment.project.product_id

        scan_list = NotificationService._gather_scan_details(db.session, [imp.id], product_id)
        titles = {f['title'] for f in scan_list[0]['findings']}
        self.assertIn('New High Vuln', titles)
        self.assertNotIn('Old High Vuln From Last Month', titles)

        closed_titles = {f['title'] for f in scan_list[0]['closed_findings']}
        self.assertIn('Fixed Critical Vuln', closed_titles)

        # stats['active'] is scoped to this scan's own tool (see
        # _tool_severity_stats) — in this single-tool fixture that's every
        # currently-active finding under that tool, regardless of which
        # import created it.
        self.assertEqual(scan_list[0]['stats']['active'], 2)

    def test_active_critical_high_stats_scoped_to_this_scans_own_tool(self):
        """Product-wide totals (same number repeated under every tool's
        block in one email, e.g. both Trivy and Dependency Check showing
        the same 'Total Active') read as wrong even though technically
        correct — reverted to per-tool: each scan block's
        stats['active']/['critical']/['high'] must reflect only that block's
        own tool, not every tool combined."""
        from services.notification_service import NotificationService
        from models import NativeFinding, NativeTest, NativeScanTool

        test, imp = self._make_scan_fixture()
        product_id = test.environment.project.product_id

        other_tool = NativeScanTool(name='Dependency Check Scan')
        db.session.add(other_tool)
        db.session.commit()
        other_test = NativeTest(environment_id=test.environment_id, scan_tool_id=other_tool.id)
        db.session.add(other_test)
        db.session.commit()

        db.session.add_all([
            NativeFinding(test_id=test.id, title='Trivy Critical', severity='Critical', active=True),
            NativeFinding(test_id=other_test.id, title='Dep-Check High 1', severity='High', active=True),
            NativeFinding(test_id=other_test.id, title='Dep-Check High 2', severity='High', active=True),
        ])
        db.session.commit()

        # imp's test uses the fixture's original tool (Trivy Scan) — its
        # block must only count 'Trivy Critical', not the other tool's findings.
        scan_list = NotificationService._gather_scan_details(db.session, [imp.id], product_id)
        stats = scan_list[0]['stats']
        self.assertEqual(stats['active'], 1)
        self.assertEqual(stats['critical'], 1)
        self.assertEqual(stats['high'], 0)

    @patch('services.notification_service.send_scan_notification')
    @patch('services.ai_review_service.trigger_batch_ai_review')
    @patch('utils.async_sync.trigger_finding_sync')
    def test_process_pending_notifications_neither_syncs_issues_nor_triggers_ai_review(
        self, mock_finding_sync, mock_batch_review, mock_send_email
    ):
        """Neither the GitLab/issue sync of closed findings nor AI review runs from
        this pipeline. AI review moved to services/import_service.py, dispatched
        directly at import time for every eligible new finding (this path never
        needed the >=3-Critical/High-findings gate once the dispatch point moved);
        the issue sync moved there too (ISSUE-EVENTS-01 part A: the import stages
        the issue syncs in its own transaction and the one-minute drain closes the
        linked issues). This is a regression guard against any of these paths
        coming back here and double-triggering the work for the same findings."""
        from services.notification_service import NotificationService
        from models import NativeFinding, NativePendingNotification, NativeProject, NativeAppUser
        from datetime import datetime, timedelta, timezone

        test, imp = self._make_scan_fixture()
        now = datetime.now(timezone.utc)

        manager = NativeAppUser(username='pm', first_name='Prod', last_name='Manager', email='pm@example.com')
        db.session.add(manager)
        db.session.commit()
        product = db.session.get(NativeProject, test.environment.project.product_id)
        product.product_manager_id = manager.id
        db.session.commit()

        findings = [
            NativeFinding(test_id=test.id, title=f'High Vuln {i}', severity='High', active=True, created=now)
            for i in range(3)
        ]
        closed_finding = NativeFinding(
            test_id=test.id, title='Fixed Vuln', severity='Critical', active=False,
            created=now - timedelta(days=30), mitigated=now
        )
        db.session.add_all(findings + [closed_finding])
        db.session.commit()
        closed_finding_id = closed_finding.id
        for observed in findings:
            self._observe(test, imp, observed, 'new')
        self._observe(test, imp, closed_finding, 'closed')

        pending = NativePendingNotification(
            product_id=product.id, test_import_ids_json=[imp.id],
            scheduled_send_at=now - timedelta(seconds=1)
        )
        db.session.add(pending)
        db.session.commit()

        mock_send_email.return_value = True
        NotificationService.process_pending_notifications(self.app)

        mock_batch_review.assert_not_called()
        mock_finding_sync.assert_not_called()

        refreshed = db.session.get(NativePendingNotification, pending.id)
        self.assertTrue(refreshed.sent)

    def test_claim_pending_notification_only_one_winner(self):
        """Regression: process_pending_notifications used to query sent=False
        for the whole batch and only flip it to True in one commit at the
        end of the loop — two schedulers racing (e.g. two pods briefly
        overlapping during a rollover) could both read the same unsent row
        and both send. _claim_pending_notification closes that with an
        atomic UPDATE...WHERE checked per record."""
        from services.notification_service import _claim_pending_notification
        from models import NativePendingNotification
        from datetime import datetime, timezone

        # `product_id` is a real foreign key to n_product. The literal 1 worked
        # only while SQLite ignored the reference; PostgreSQL rejects the insert
        # outright, so the row this test claims a lease on has to really exist.
        from models.native import NativeProject
        owner_project = NativeProject(name='Claim Race Product')
        db.session.add(owner_project)
        db.session.commit()

        pending = NativePendingNotification(
            product_id=owner_project.id, test_import_ids_json=[1], sent=False,
            scheduled_send_at=datetime.now(timezone.utc),
        )
        db.session.add(pending)
        db.session.commit()

        now = datetime.now(timezone.utc)
        owner = _claim_pending_notification(pending.id, now)
        self.assertTrue(owner, "the first caller takes the lease")
        self.assertIsNone(_claim_pending_notification(pending.id, now),
                          "the second finds it already leased")

        # Lifecycle-11: the claim is a LEASE, not a delivery. It used to set
        # sent=True before anything was sent, so a worker dying here lost the
        # notification silently.
        db.session.refresh(pending)
        self.assertFalse(pending.sent, "claiming is not sending")
        self.assertEqual(pending.claim_owner, owner)

    def test_priority_service_execution(self):
        """Test PriorityService initialization and logic fallbacks."""
        from services.priority_service import PriorityService
        from models.native import NativePrioritizationEngine
        
        # Clear pre-seeded engines to avoid interference
        db.session.query(NativePrioritizationEngine).delete()
        db.session.commit()

        # Create engine
        engine = NativePrioritizationEngine(
            name="Default Engine",
            is_default=True,
            weights={"severity": 35, "exploitability": 25, "criticality": 20, "user_records": 5, "revenue": 5, "external_audience": 5, "internet_accessible": 5},
            risk_thresholds={"urgent": 800, "needs_action": 500, "medium": 200}
        )
        db.session.add(engine)
        db.session.commit()
        
        priority_service = PriorityService(db.session)
        fetched_engine = priority_service.get_engine_for_product(101)
        self.assertIsNotNone(fetched_engine)
        self.assertEqual(fetched_engine.name, "Default Engine")

    def test_require_product_access_decorator(self):
        """Ensure access decorator checks team membership constraints."""
        from services.access_service import get_project_access_level
        from models import User
        from models.native import NativeProject, NativeProjectMember
        
        # Setup regular user
        normal_user = User(id='user-uuid-1', name='Developer', email='dev@example.com')
        normal_user.role = 'user'
        db.session.add(normal_user)

        # The grant points at a real project. `NativeProjectMember.product_id`
        # is a foreign key to `n_product`, which is NativeProject's table -- the
        # naming is the known post-rename trap. The literal 29 referenced
        # nothing, which only passed because SQLite did not enforce it.
        project = NativeProject(name='Decorator Access Project')
        db.session.add(project)
        db.session.flush()
        
        # Setup direct product access
        access = NativeProjectMember(
            user_id='user-uuid-1',
            product_id=project.id,
            access_level='maintainer'
        )
        db.session.add(access)
        db.session.commit()
        
        # Resolve
        level = get_project_access_level(normal_user, project.id)
        self.assertEqual(level, 'maintainer')

    def test_team_product_type_assignment_lifecycle(self):
        """Test assigning and unassigning a ProductType to a team."""
        from models.native import NativeProduct, NativeProductTeam
        pt = NativeProduct(name="Core Platform")
        team = NativeTeam(name="SecOps Team")
        db.session.add_all([pt, team])
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin-user-uuid'

        # Assign ProductType to Team
        resp = self.client.post(f'/teams/{team.id}/product_types', data={
            'product_type_id': str(pt.id),
            'access_level': 'maintainer'
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        link = db.session.query(NativeProductTeam).filter_by(team_id=team.id, product_type_id=pt.id).first()
        self.assertIsNotNone(link)
        self.assertEqual(link.access_level, 'maintainer')

        # Unassign ProductType from Team
        resp_del = self.client.post(f'/teams/{team.id}/product_types/delete', data={
            'product_type_id': str(pt.id)
        }, follow_redirects=True)
        self.assertEqual(resp_del.status_code, 200)

        link_after = db.session.query(NativeProductTeam).filter_by(team_id=team.id, product_type_id=pt.id).first()
        self.assertIsNone(link_after)

    def test_team_product_assignment_lifecycle(self):
        """Regression test for add_team_product / remove_team_product (NativeProjectTeam).
        Ensures the original Product-team assignment route is not accidentally removed again.
        Ref: Plan 09 review rejection — remove_team_product was deleted and its path reused."""
        from models.native import NativeProduct, NativeProject, NativeProjectTeam
        pt = NativeProduct(name="Regression PT")
        prod = NativeProject(name="Regression Prod", prod_type_id=None)
        team = NativeTeam(name="Regression Team")
        db.session.add_all([pt, team])
        db.session.commit()
        prod.prod_type_id = pt.id
        db.session.add(prod)
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin-user-uuid'

        # Assign Product to Team
        resp = self.client.post(f'/teams/{team.id}/products', data={
            'product_id': str(prod.id),
            'access_level': 'developer'
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        link = db.session.query(NativeProjectTeam).filter_by(team_id=team.id, product_id=prod.id).first()
        self.assertIsNotNone(link, "NativeProjectTeam row must exist after add_team_product")
        self.assertEqual(link.access_level, 'developer')

        # Unassign Product from Team (this route was deleted in buggy Plan 09 implementation)
        resp_del = self.client.post(f'/teams/{team.id}/products/delete', data={
            'product_id': str(prod.id)
        }, follow_redirects=True)
        self.assertEqual(resp_del.status_code, 200)

        link_after = db.session.query(NativeProjectTeam).filter_by(team_id=team.id, product_id=prod.id).first()
        self.assertIsNone(link_after, "NativeProjectTeam row must be gone after remove_team_product")

    def test_team_owner_can_manage_team_without_global_admin_role(self):
        """A team's own 'owner' member can add/remove members and product
        grants without needing the global admin/sec_admin role -- the
        NativeTeamMember.role field must actually gate something, not just
        be a display label."""
        from models.native import NativeTeamMember, NativeProject, NativeProduct, NativeProjectTeam
        team = NativeTeam(name="Self-Managed Team")
        db.session.add(team)
        db.session.commit()

        owner = User(id='team-owner-uuid', name='Team Owner', email='owner@example.com')
        owner.role = 'user'
        newbie = User(id='newbie-uuid', name='Newbie', email='newbie@example.com')
        newbie.role = 'user'
        db.session.add_all([owner, newbie])
        db.session.add(NativeTeamMember(team_id=team.id, user_id=owner.id, role='owner'))
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = owner.id

        # Owner can add a member.
        resp = self.client.post(f'/teams/{team.id}/members', data={
            'user_id': newbie.id, 'role': 'member'
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIsNotNone(
            db.session.query(NativeTeamMember).filter_by(team_id=team.id, user_id=newbie.id).first()
        )

        # Owner can assign product access to the team -- but, since owner decision t61 (2026-10-17), only on a
        # Project the team owner owns themselves. Without that grant the same request is refused (see
        # tests/test_team_grant_limit.py for the full rule).
        from models.native import NativeProjectMember
        pt = NativeProduct(name="Owner-Managed PT")
        prod = NativeProject(name="Owner-Managed Prod", prod_type_id=None)
        db.session.add(pt); db.session.commit()
        prod.prod_type_id = pt.id
        db.session.add(prod); db.session.commit()

        refused = self.client.post(f'/teams/{team.id}/products', data={
            'product_id': str(prod.id), 'access_level': 'developer'
        }, follow_redirects=True)
        self.assertEqual(refused.status_code, 200)
        self.assertIsNone(
            db.session.query(NativeProjectTeam).filter_by(team_id=team.id, product_id=prod.id).first()
        )

        db.session.add(NativeProjectMember(product_id=prod.id, user_id=owner.id, access_level='owner'))
        db.session.commit()

        resp2 = self.client.post(f'/teams/{team.id}/products', data={
            'product_id': str(prod.id), 'access_level': 'developer'
        }, follow_redirects=True)
        self.assertEqual(resp2.status_code, 200)
        self.assertIsNotNone(
            db.session.query(NativeProjectTeam).filter_by(team_id=team.id, product_id=prod.id).first()
        )

    def test_plain_team_member_cannot_manage_team(self):
        """A team 'member' (not 'owner', not global admin/sec_admin) must be
        denied when trying to manage the team's membership or grants."""
        from models.native import NativeTeamMember
        team = NativeTeam(name="Guarded Team")
        db.session.add(team)
        db.session.commit()

        member = User(id='plain-member-uuid', name='Plain Member', email='plainmember@example.com')
        member.role = 'user'
        other = User(id='other-user-uuid', name='Other', email='other@example.com')
        other.role = 'user'
        db.session.add_all([member, other])
        db.session.add(NativeTeamMember(team_id=team.id, user_id=member.id, role='member'))
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = member.id

        resp = self.client.post(f'/teams/{team.id}/members', data={
            'user_id': other.id, 'role': 'member'
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIsNone(
            db.session.query(NativeTeamMember).filter_by(team_id=team.id, user_id=other.id).first()
        )

    def test_team_owner_of_one_team_cannot_manage_another_team(self):
        """Owner status must be scoped per-team, not global -- being an
        owner of Team A must not grant management rights on Team B."""
        from models.native import NativeTeamMember
        team_a = NativeTeam(name="Team A")
        team_b = NativeTeam(name="Team B")
        db.session.add_all([team_a, team_b])
        db.session.commit()

        owner_a = User(id='owner-a-uuid', name='Owner A', email='ownera@example.com')
        owner_a.role = 'user'
        target = User(id='target-uuid', name='Target', email='target@example.com')
        target.role = 'user'
        db.session.add_all([owner_a, target])
        db.session.add(NativeTeamMember(team_id=team_a.id, user_id=owner_a.id, role='owner'))
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = owner_a.id

        resp = self.client.post(f'/teams/{team_b.id}/members', data={
            'user_id': target.id, 'role': 'member'
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIsNone(
            db.session.query(NativeTeamMember).filter_by(team_id=team_b.id, user_id=target.id).first()
        )

    def test_a_non_member_cannot_view_team_detail(self):
        """N4: a team's page lists member e-mails and roles and the Projects/Products it can access, so it is read
        by admin, sec_admin and the team's own members only (tests/test_team_visibility_last_owner.py has the rest)."""
        team = NativeTeam(name="Viewable Team")
        db.session.add(team)
        db.session.commit()

        outsider = User(id='outsider-view-uuid', name='Outsider', email='outsiderview@example.com')
        outsider.role = 'user'
        db.session.add(outsider)
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = outsider.id

        resp = self.client.get(f'/teams/{team.id}')
        self.assertEqual(resp.status_code, 302)
        self.assertNotIn(f'/teams/{team.id}', resp.headers['Location'])

    def test_add_team_members_multi(self):
        """Test adding multiple users to a team in a single POST request."""
        from models.native import NativeTeamMember
        team = NativeTeam(name="Multi User Team")
        db.session.add(team)
        u1 = User(id='u1-uuid', name='User 1', email='u1@example.com')
        u1.role = 'user'
        u2 = User(id='u2-uuid', name='User 2', email='u2@example.com')
        u2.role = 'user'
        db.session.add_all([u1, u2])
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin-user-uuid'

        resp = self.client.post(f'/teams/{team.id}/members', data={
            'user_id': [u1.id, u2.id],
            'role': 'member'
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        members = db.session.query(NativeTeamMember).filter_by(team_id=team.id).all()
        self.assertEqual(len(members), 2)
        member_uids = {m.user_id for m in members}
        self.assertIn(u1.id, member_uids)
        self.assertIn(u2.id, member_uids)

    def test_team_product_in_place_access_level_update(self):
        """Test in-place update of access_level for existing product team assignment."""
        from models.native import NativeProject, NativeProjectTeam
        team = NativeTeam(name="Product Access Team")
        prod = NativeProject(name="Target Product")
        db.session.add_all([team, prod])
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin-user-uuid'

        # Assign as viewer
        resp = self.client.post(f'/teams/{team.id}/products', data={
            'product_id': prod.id,
            'access_level': 'viewer'
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        link = db.session.query(NativeProjectTeam).filter_by(team_id=team.id, product_id=prod.id).first()
        self.assertEqual(link.access_level, 'viewer')

        # Update in-place to maintainer
        resp = self.client.post(f'/teams/{team.id}/products', data={
            'product_id': prod.id,
            'access_level': 'maintainer'
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        link = db.session.query(NativeProjectTeam).filter_by(team_id=team.id, product_id=prod.id).first()
        self.assertEqual(link.access_level, 'maintainer')

    def test_team_product_type_in_place_access_level_update(self):
        """Test in-place update of access_level for existing product type team assignment."""
        from models.native import NativeProduct, NativeProductTeam
        team = NativeTeam(name="Product Type Access Team")
        pt = NativeProduct(name="Target Product Type")
        db.session.add_all([team, pt])
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin-user-uuid'

        # Assign as viewer
        resp = self.client.post(f'/teams/{team.id}/product_types', data={
            'product_type_id': pt.id,
            'access_level': 'viewer'
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        link = db.session.query(NativeProductTeam).filter_by(team_id=team.id, product_type_id=pt.id).first()
        self.assertEqual(link.access_level, 'viewer')

        # Update in-place to owner
        resp = self.client.post(f'/teams/{team.id}/product_types', data={
            'product_type_id': pt.id,
            'access_level': 'owner'
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        link = db.session.query(NativeProductTeam).filter_by(team_id=team.id, product_type_id=pt.id).first()
        self.assertEqual(link.access_level, 'owner')

    def test_gather_no_fix_accepted_window_and_status(self):
        """Test that _gather_no_fix_accepted only returns active rows within the time window."""
        from datetime import datetime, timezone, timedelta
        from models.native import NativeTest, NativeFinding, NativeTestImport, NativeNoFixAutoRA, NativeEnvironment, NativeProduct, NativeProject
        from services.notification_service import NotificationService

        pt = NativeProduct(name="NFA PT")
        db.session.add(pt); db.session.flush()
        prod = NativeProject(name="NFA Prod", prod_type_id=pt.id)
        db.session.add(prod); db.session.flush()
        env = NativeEnvironment(name="NFA Env", product_id=prod.id)
        db.session.add(env); db.session.flush()
        test = NativeTest(environment_id=env.id)
        db.session.add(test); db.session.flush()

        now = datetime.now(timezone.utc)
        imp = NativeTestImport(test_id=test.id, created=now)
        db.session.add(imp); db.session.flush()

        # Finding 1: active, first_checked_at inside window (5 mins ago) -> should match
        f1 = NativeFinding(test_id=test.id, title="Finding 1", severity="High", active=True)
        db.session.add(f1); db.session.flush()
        ra1 = NativeNoFixAutoRA(
            finding_id=f1.id, ecosystem="pypi", package_name="pkg1",
            installed_version="1.0.0", status="active",
            first_checked_at=now - timedelta(minutes=5)
        )

        # Finding 2: active, first_checked_at outside window (2 hours ago) -> should be excluded
        f2 = NativeFinding(test_id=test.id, title="Finding 2", severity="Medium", active=True)
        db.session.add(f2); db.session.flush()
        ra2 = NativeNoFixAutoRA(
            finding_id=f2.id, ecosystem="npm", package_name="pkg2",
            installed_version="2.0.0", status="active",
            first_checked_at=now - timedelta(hours=2)
        )

        # Finding 3: check_failed, first_checked_at inside window -> should be excluded (not active)
        f3 = NativeFinding(test_id=test.id, title="Finding 3", severity="Low", active=True)
        db.session.add(f3); db.session.flush()
        ra3 = NativeNoFixAutoRA(
            finding_id=f3.id, ecosystem="maven", package_name="pkg3",
            installed_version="3.0.0", status="check_failed",
            first_checked_at=now - timedelta(minutes=5)
        )

        db.session.add_all([ra1, ra2, ra3])
        db.session.commit()

        results = NotificationService._gather_no_fix_accepted(db.session, [imp.id])
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['finding_id'], f1.id)
        self.assertEqual(results[0]['package_name'], 'pkg1')
        self.assertEqual(results[0]['ecosystem'], 'pypi')
        self.assertEqual(results[0]['severity'], 'High')

    def test_send_scan_notification_with_no_fix_accepted(self):
        """Test that send_scan_notification renders without errors when no_fix_accepted is passed."""
        from services.email_service import send_scan_notification
        users = [{'name': 'User 1', 'email': 'u1@example.com', 'role': 'Developer'}]
        scan_list = [{
            'scan_info': {'tool': 'Trivy', 'date': '2026-08-26', 'engagement': 'Dev', 'branch': 'main', 'build_id': '101'},
            'stats': {'active': 5, 'critical': 1, 'high': 2, 'new': 1, 'closed': 0},
            'findings': [{'id': 1, 'title': 'High Bug', 'severity': 'High'}],
            'closed_findings': []
        }]
        no_fix_accepted = [{
            'finding_id': 10,
            'title': 'Vulnerability in requests',
            'severity': 'Medium',
            'package_name': 'requests',
            'installed_version': '2.25.1',
            'ecosystem': 'pypi'
        }]

        # In testing mode, app_mode != 'production' so it suppresses sending and returns True
        res = send_scan_notification(users, 1, "Test Product", scan_list, no_fix_accepted=no_fix_accepted)
        self.assertTrue(res)
