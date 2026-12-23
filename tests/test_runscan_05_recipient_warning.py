"""RUNSCAN-05: warn when a project has no scan notification recipients.

Covers:
- `NotificationService.has_recipients`: read-only check reusing `_resolve_recipients`'s
  exact resolution rules (product manager, technical contact, direct and inherited
  members and teams, extra recipients, deactivated users, and per-project/global
  notification preferences).
- Scan detail page (`/scans/<id>`): shows the warning when the job's project has no
  recipients, hides it when it does, shows the Notification Settings link only to
  users who may edit that page (`maintainer`, `owner`, `admin`, `sec_admin`), resolves
  recipients once per render, and translates into Turkish.
- Run scan form (`/scans/run`): no warning before a project is chosen, shows the
  warning once a project/environment is chosen, link only for editors, hides it when
  recipients exist, resolves once per render, and never leaks across unauthorized
  `?project_id=`.
"""
import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from flask_babel import refresh

from models import db
from models.native import (
    NativeAppUser,
    NativeEnvironment,
    NativeNotificationConfig,
    NativeProduct,
    NativeProductMember,
    NativeProductTeam,
    NativeProject,
    NativeProjectMember,
    NativeProjectTeam,
    NativeTeam,
    NativeTeamMember,
    NativeUserNotificationPref,
)
from services.notification_service import NotificationService
from tests.manual_scan_test_utils import ManualScanTestBase

WARNING_EN = 'This project has no notification recipients; new findings from this scan are not emailed.'
WARNING_TR = 'Bu projede bildirim alıcısı yok; bu taramadaki yeni bulgular e-postayla gönderilmez.'


class _RecipientWarningBase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()

    def make_empty_project(self, name='silent-service'):
        """A fresh Product -> Project -> Environment with zero contacts, members, teams or extra recipients."""
        portfolio = NativeProduct(name=f'{name}-portfolio')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        environment = NativeEnvironment(
            name='Production',
            product_id=project.id,
            source_code_management_uri=f'https://gitlab.example.com/secops/{name}',
        )
        db.session.add(environment)
        db.session.commit()
        return portfolio, project, environment

    def grant_project(self, project, user, level):
        db.session.add(NativeProjectMember(product_id=project.id, user_id=user.id, access_level=level))
        db.session.commit()

    def set_pref(self, user, level, *, project=None, custom_scan=True):
        row = NativeUserNotificationPref(
            user_id=user.id,
            product_id=project.id if project is not None else None,
            level=level,
            custom_scan=custom_scan,
        )
        db.session.add(row)
        db.session.commit()
        return row


class HasRecipientsHelperTest(_RecipientWarningBase):

    def test_empty_or_missing_project_returns_false(self):
        _, project, _ = self.make_empty_project('empty-helper')
        self.assertFalse(NotificationService.has_recipients(db.session, project))
        self.assertFalse(NotificationService.has_recipients(db.session, project.id))
        self.assertFalse(NotificationService.has_recipients(db.session, None))
        self.assertFalse(NotificationService.has_recipients(db.session, 99999999))
        self.assertEqual(NotificationService._resolve_recipients(db.session, project), [])

    def test_product_manager_and_technical_contact_count(self):
        _, proj_pm, _ = self.make_empty_project('pm-only')
        pm = NativeAppUser(username='pm', first_name='Pat', last_name='Manager', email='pm@example.com')
        db.session.add(pm)
        db.session.flush()
        proj_pm.product_manager_id = pm.id
        db.session.commit()
        self.assertTrue(NotificationService.has_recipients(db.session, proj_pm))

        _, proj_tc, _ = self.make_empty_project('tc-only')
        tc = NativeAppUser(username='tc', first_name='Terry', last_name='Contact', email='tc@example.com')
        db.session.add(tc)
        db.session.flush()
        proj_tc.technical_contact_id = tc.id
        db.session.commit()
        self.assertTrue(NotificationService.has_recipients(db.session, proj_tc))

        # Dual role combining in _resolve_recipients stays intact after refactor.
        proj_pm.technical_contact_id = pm.id
        db.session.commit()
        resolved = NotificationService._resolve_recipients(db.session, proj_pm)
        self.assertEqual(len(resolved), 1)
        self.assertEqual(resolved[0]['role'], 'Product Manager & Technical Contact')

    def test_member_opt_out_and_custom_preferences(self):
        _, project, _ = self.make_empty_project('pref-check')
        member = self.make_user('member-pref')
        self.grant_project(project, member, 'developer')
        self.assertTrue(NotificationService.has_recipients(db.session, project))

        # Project-specific disable turns the only member off -> no recipients.
        pref = self.set_pref(member, 'disabled', project=project)
        self.assertFalse(NotificationService.has_recipients(db.session, project))
        self.assertEqual(NotificationService._resolve_recipients(db.session, project), [])

        # Custom preference with custom_scan=False -> no recipients; True -> recipient again.
        pref.level = 'custom'
        pref.custom_scan = False
        db.session.commit()
        self.assertFalse(NotificationService.has_recipients(db.session, project))

        pref.custom_scan = True
        db.session.commit()
        self.assertTrue(NotificationService.has_recipients(db.session, project))

        # Global disable applies when there is no project-specific preference,
        # and a project-specific opt-in overrides the global disable.
        db.session.delete(pref)
        db.session.commit()
        self.set_pref(member, 'disabled', project=None)
        self.assertFalse(NotificationService.has_recipients(db.session, project))

        self.set_pref(member, 'watch', project=project)
        self.assertTrue(NotificationService.has_recipients(db.session, project))

    def test_deactivated_member_does_not_count(self):
        _, project, _ = self.make_empty_project('deactivated-check')
        user = self.make_user('deactivated-member', role='deactivated')
        self.grant_project(project, user, 'maintainer')
        self.assertFalse(NotificationService.has_recipients(db.session, project))

    def test_product_member_and_team_members_count(self):
        portfolio_a, proj_a, _ = self.make_empty_project('prod-member')
        p_member = self.make_user('portfolio-member')
        db.session.add(NativeProductMember(product_type_id=portfolio_a.id, user_id=p_member.id, access_level='viewer'))
        db.session.commit()
        self.assertTrue(NotificationService.has_recipients(db.session, proj_a))

        _, proj_b, _ = self.make_empty_project('proj-team')
        t_member = self.make_user('project-team-member')
        team_b = NativeTeam(name='Team B')
        db.session.add(team_b)
        db.session.flush()
        db.session.add(NativeTeamMember(team_id=team_b.id, user_id=t_member.id))
        db.session.add(NativeProjectTeam(product_id=proj_b.id, team_id=team_b.id, access_level='developer'))
        db.session.commit()
        self.assertTrue(NotificationService.has_recipients(db.session, proj_b))

        portfolio_c, proj_c, _ = self.make_empty_project('prod-team')
        pt_member = self.make_user('portfolio-team-member')
        team_c = NativeTeam(name='Team C')
        db.session.add(team_c)
        db.session.flush()
        db.session.add(NativeTeamMember(team_id=team_c.id, user_id=pt_member.id))
        db.session.add(NativeProductTeam(product_type_id=portfolio_c.id, team_id=team_c.id, access_level='viewer'))
        db.session.commit()
        self.assertTrue(NotificationService.has_recipients(db.session, proj_c))

    def test_extra_recipients_count_and_invalid_entries_ignored(self):
        _, project, _ = self.make_empty_project('extra-check')
        cfg = NativeNotificationConfig(product_id=project.id, extra_recipients=['', 'not-an-address'])
        db.session.add(cfg)
        db.session.commit()
        self.assertFalse(NotificationService.has_recipients(db.session, project))

        cfg.extra_recipients = ['secops@example.com']
        db.session.commit()
        self.assertTrue(NotificationService.has_recipients(db.session, project))


class ScanDetailRecipientWarningTest(_RecipientWarningBase):

    def test_detail_shows_warning_with_link_for_editors(self):
        _, project, env = self.make_empty_project('detail-editors')
        admin = self.make_user('admin-editor', role='admin')
        sec_admin = self.make_user('sec-admin-editor', role='sec_admin')
        opted_out_maintainer = self.make_user('maint-opted-out')
        self.grant_project(project, opted_out_maintainer, 'maintainer')
        self.set_pref(opted_out_maintainer, 'disabled', project=project)

        job = self.enqueue(environment=env, requested_by=admin)
        settings_href = f'/config/products/{project.id}/notifications'

        for viewer in (admin, sec_admin, opted_out_maintainer):
            self.login(viewer.id)
            resp = self.client.get(f'/scans/{job.id}')
            self.assertEqual(resp.status_code, 200)
            html = resp.get_data(as_text=True)
            self.assertIn('data-no-recipients-warning', html, viewer.id)
            self.assertIn(WARNING_EN, html, viewer.id)
            self.assertIn(settings_href, html, viewer.id)
            self.assertIn('Notification Settings', html, viewer.id)

    def test_detail_shows_warning_without_link_for_non_editors(self):
        _, project, env = self.make_empty_project('detail-non-editors')
        admin = self.make_user('admin-creator', role='admin')
        viewer = self.make_user('plain-viewer')
        manager = self.make_user('ro-manager', role='manager')
        dev = self.make_user('dev-opted-out')
        self.grant_project(project, dev, 'developer')
        self.set_pref(dev, 'disabled', project=project)

        job = self.enqueue(environment=env, requested_by=admin)
        settings_href = f'/config/products/{project.id}/notifications'

        for person in (viewer, manager, dev):
            self.login(person.id)
            resp = self.client.get(f'/scans/{job.id}')
            self.assertEqual(resp.status_code, 200)
            html = resp.get_data(as_text=True)
            self.assertIn('data-no-recipients-warning', html, person.id)
            self.assertIn(WARNING_EN, html, person.id)
            self.assertNotIn(settings_href, html, person.id)
            self.assertNotIn('status-band-link', html, person.id)

    def test_detail_hides_warning_when_project_has_recipients(self):
        job = self.enqueue(requested_by=self.maintainer)
        self.login(self.maintainer.id)
        html = self.client.get(f'/scans/{job.id}').get_data(as_text=True)
        self.assertNotIn('data-no-recipients-warning', html)
        self.assertNotIn(WARNING_EN, html)

        # Adding an extra recipient clears the warning on an otherwise empty project.
        _, project, env = self.make_empty_project('detail-extra')
        admin = self.make_user('admin-extra', role='admin')
        empty_job = self.enqueue(environment=env, requested_by=admin)
        self.login(admin.id)
        self.assertIn('data-no-recipients-warning', self.client.get(f'/scans/{empty_job.id}').get_data(as_text=True))

        db.session.add(NativeNotificationConfig(product_id=project.id, extra_recipients=['alerts@example.com']))
        db.session.commit()
        self.assertNotIn('data-no-recipients-warning', self.client.get(f'/scans/{empty_job.id}').get_data(as_text=True))

    def test_detail_resolves_recipients_once_per_render(self):
        _, _, env = self.make_empty_project('detail-once')
        admin = self.make_user('admin-once', role='admin')
        job = self.enqueue(environment=env, requested_by=admin)
        self.login(admin.id)
        with patch.object(NotificationService, 'has_recipients', wraps=NotificationService.has_recipients) as spy:
            resp = self.client.get(f'/scans/{job.id}')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(spy.call_count, 1)

    def test_detail_warning_turkish_translation(self):
        _, _, env = self.make_empty_project('detail-tr')
        admin = self.make_user('admin-tr', role='admin')
        admin.locale = 'tr'
        db.session.commit()
        refresh()
        job = self.enqueue(environment=env, requested_by=admin)
        self.login(admin.id)
        html = self.client.get(f'/scans/{job.id}').get_data(as_text=True)
        self.assertIn(WARNING_TR, html)
        self.assertIn('Bildirim ayarları', html)


class RunScanFormRecipientWarningTest(_RecipientWarningBase):

    def test_run_form_has_no_warning_before_project_is_chosen(self):
        admin = self.make_user('admin-run-bare', role='admin')
        self.login(admin.id)
        resp = self.client.get('/scans/run')
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertNotIn('data-no-recipients-warning', html)
        self.assertNotIn(WARNING_EN, html)

    def test_run_form_shows_warning_with_link_for_editor_once_chosen(self):
        _, project, env = self.make_empty_project('run-editor')
        admin = self.make_user('admin-run-editor', role='admin')
        opted_out_maintainer = self.make_user('run-maint-off')
        self.grant_project(project, opted_out_maintainer, 'maintainer')
        self.set_pref(opted_out_maintainer, 'disabled', project=project)
        settings_href = f'/config/products/{project.id}/notifications'

        for query in ({'environment_id': env.id}, {'project_id': project.id}):
            for person in (admin, opted_out_maintainer):
                self.login(person.id)
                resp = self.client.get('/scans/run', query_string=query)
                self.assertEqual(resp.status_code, 200)
                html = resp.get_data(as_text=True)
                self.assertIn('data-no-recipients-warning', html, (person.id, query))
                self.assertIn(WARNING_EN, html, (person.id, query))
                self.assertIn(settings_href, html, (person.id, query))

    def test_run_form_shows_warning_without_link_for_developer(self):
        _, project, env = self.make_empty_project('run-dev')
        dev = self.make_user('run-dev-off')
        self.grant_project(project, dev, 'developer')
        self.set_pref(dev, 'disabled', project=project)
        settings_href = f'/config/products/{project.id}/notifications'

        self.login(dev.id)
        resp = self.client.get('/scans/run', query_string={'environment_id': env.id})
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn('data-no-recipients-warning', html)
        self.assertIn(WARNING_EN, html)
        self.assertNotIn(settings_href, html)
        self.assertNotIn('status-band-link', html)

    def test_run_form_hides_warning_when_project_has_recipients(self):
        self.login(self.maintainer.id)
        resp = self.client.get('/scans/run', query_string={'environment_id': self.environment.id})
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertNotIn('data-no-recipients-warning', html)
        self.assertNotIn(WARNING_EN, html)

    def test_run_form_resolves_recipients_once_per_render(self):
        _, _, env = self.make_empty_project('run-once')
        admin = self.make_user('admin-run-once', role='admin')
        self.login(admin.id)
        with patch.object(NotificationService, 'has_recipients', wraps=NotificationService.has_recipients) as spy:
            resp = self.client.get('/scans/run', query_string={'environment_id': env.id})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(spy.call_count, 1)

    def test_run_form_does_not_leak_warning_for_unauthorized_project_query(self):
        _, project, _ = self.make_empty_project('run-unauth')
        viewer = self.make_user('run-plain-viewer')
        self.login(viewer.id)
        resp = self.client.get('/scans/run', query_string={'project_id': project.id})
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertNotIn('data-no-recipients-warning', html)
        self.assertNotIn(WARNING_EN, html)
