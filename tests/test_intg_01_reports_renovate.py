"""INTG-01, H1, H2 and H8: the Renovate refresh reads the projects' SCM address, the Issue Tracking page is scoped to
the viewer and shows every tracker, and a GitLab path is resolved only from an address on the configured GitLab host.

H1: `refresh_renovate_cache` read `info['gitlab_url']`, a key the product dictionary lost in the 2026-08-10 rewrite
(`scm_url` since), so no project was ever scanned; and it took only hosts with "gitlab" in their name, so a
self-managed instance on any other name was skipped.

H2: `/reports/issues` had `@login_required` and nothing else: any signed-in user saw the linked findings of every
project. It also read the GitLab-only columns, so a Jira or GitHub link rendered as "#None" with a GitLab icon.
The scope is the same rule the workbench uses: None for admin and sec_admin, an explicit-grant list for everyone
else, and an empty list means nothing, never everything.

H8: `resolve_gitlab_path` turned any SCM address into a GitLab path, host unread, so `github.com/owner/repo` was
asked from GitLab as `owner/repo`; AI review then read whichever GitLab project sits at that path.

Follow-up to H2: the Issue Tracking page was reachable only by its URL (its sidebar link went with the Reports group in
the February redesign), and its column headers were the only ones in the application passed to `sortable_th` as bare
English. It is linked from the sidebar for every signed-in role now (the page scopes itself), and the headers are marked
for translation.
"""
import os
import re
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

GITLAB = 'https://code.example.com'          # no "gitlab" in the name, on purpose (H1)


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        db.create_all()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('GITLAB_URL', GITLAB)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def user(self, uid, role='user'):
        from models import User
        user = User(id=uid, name=uid, email=f'{uid}@example.com')
        user.role = role
        self.db.session.add(user)
        self.db.session.commit()
        return user

    def project(self, name, scm_uris=(), portfolio=None):
        """A project with one environment per SCM address (in that order), and one finding on the first one."""
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        if portfolio is None:
            portfolio = NativeProduct(name=f'{name} portfolio')
            self.db.session.add(portfolio)
            self.db.session.flush()
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        envs = []
        for uri in scm_uris or (None,):
            env = NativeEnvironment(name=f'env {len(envs) + 1}', product_id=project.id,
                                    source_code_management_uri=uri)
            self.db.session.add(env)
            self.db.session.flush()
            envs.append(env)
        tool = self.db.session.query(NativeScanTool).filter_by(name='intg01 tool').first()
        if tool is None:
            tool = NativeScanTool(name='intg01 tool')
            self.db.session.add(tool)
            self.db.session.flush()
        test = NativeTest(environment_id=envs[0].id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title=f'INTG01 {name} finding', severity='High',
                                date=date.today(), active=True, verified=False)
        self.db.session.add(finding)
        self.db.session.commit()
        project.intg_finding = finding
        project.intg_envs = envs
        return project

    def client_as(self, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client


# -- H1 ---------------------------------------------------------------------------------------------------------

class RenovateRefreshTest(_Base):

    def setUp(self):
        super().setUp()
        self.settings.set('RENOVATE_REFRESH_ENABLED', '1')
        self.gitlab = self.app.config['GITLAB_SERVICE']

    def _refresh(self):
        from routes.renovate import refresh_renovate_cache
        with patch.object(self.gitlab, 'get_app_token', return_value='app-token'), \
                patch.object(self.gitlab, 'get_renovate_mrs', return_value=[]) as mrs:
            self.assertTrue(refresh_renovate_cache(self.app))
        mrs.assert_called_once()
        token, paths = mrs.call_args.args
        self.assertEqual(token, 'app-token')
        return sorted(paths)

    def test_the_refresh_scans_the_projects_whose_address_is_on_the_gitlab_host(self):
        from models import ProjectMapping
        self.project('alpha', [f'{GITLAB}/grp/alpha'])                       # our host, no "gitlab" in its name
        self.project('beta', ['https://github.com/acme/beta'])              # another provider
        self.project('gamma', ['https://gitlab.com/other/gamma'])           # "gitlab" in the name, not our host
        self.project('delta')                                                # no address: the admin mapping
        self.db.session.add(ProjectMapping(product_name='delta', gitlab_path='mapped/delta'))
        self.db.session.commit()
        self.assertEqual(self._refresh(), ['grp/alpha', 'mapped/delta'])

    def test_the_host_is_the_configured_one_not_the_process_default(self):
        """The settings value wins over the environment default `app.config['GITLAB_URL']` carries."""
        self.settings.set('GITLAB_URL', 'https://scm.example.org')
        self.project('alpha', [f'{GITLAB}/grp/alpha'])
        self.project('epsilon', ['https://scm.example.org/team/epsilon'])
        self.assertEqual(self._refresh(), ['team/epsilon'])


# -- H8 ---------------------------------------------------------------------------------------------------------

class ResolveGitLabPathTest(_Base):

    def setUp(self):
        super().setUp()
        from services import findings_service
        findings_service._FOREIGN_SCM_HOSTS_LOGGED.clear()      # "once" is per process; start this test clean
        self.service = findings_service.FindingsService(self.db.session)

    def test_an_address_on_another_host_resolves_no_gitlab_path_and_is_logged_once(self):
        self.project('beta', ['https://github.com/acme/beta'])
        with self.assertLogs('services.findings_service', level='WARNING') as logs:
            self.assertIsNone(self.service.resolve_gitlab_path('beta'))
        self.assertEqual(len(logs.output), 1)
        self.assertIn('github.com', logs.output[0])
        with self.assertNoLogs('services.findings_service', level='WARNING'):
            self.assertIsNone(self.service.resolve_gitlab_path('beta'))

    def test_an_address_on_the_gitlab_host_resolves_and_a_foreign_one_is_passed_over(self):
        self.project('mixed', ['https://github.com/acme/mirror', f'{GITLAB}/grp/mixed'])
        self.assertEqual(self.service.resolve_gitlab_path('mixed'), 'grp/mixed')

    def test_environments_are_read_in_id_order(self):
        self.project('two', [f'{GITLAB}/grp/first', f'{GITLAB}/grp/second'])
        self.assertEqual(self.service.resolve_gitlab_path('two'), 'grp/first')

    def test_no_name_guess_for_a_project_that_lives_elsewhere(self):
        """The last-resort guess from the name ("group-project" -> "group/project") is for a project with no address
        at all. A project whose address is on another host would get a GitLab path it never had."""
        from models import ProjectMapping
        self.project('group-project', ['https://github.com/group/project'])
        self.assertIsNone(self.service.resolve_gitlab_path('group-project'))
        # The admin's explicit mapping still counts: it names a GitLab path on purpose.
        self.db.session.add(ProjectMapping(product_name='group-project', gitlab_path='mapped/project'))
        self.db.session.commit()
        self.assertEqual(self.service.resolve_gitlab_path('group-project'), 'mapped/project')

    def test_a_project_without_an_address_keeps_the_name_guess(self):
        self.project('group-project')
        self.assertEqual(self.service.resolve_gitlab_path('group-project'), 'group/project')

    def test_the_legacy_engagement_address_is_held_to_the_same_host(self):
        from models.native import NativeEngagement
        project = self.project('legacy')
        self.db.session.add(NativeEngagement(name='old', product_id=project.id,
                                             source_code_management_uri='https://github.com/acme/legacy'))
        self.db.session.commit()
        self.assertIsNone(self.service.resolve_gitlab_path('legacy'))


# -- H2 ---------------------------------------------------------------------------------------------------------

class IssueReportScopeTest(_Base):

    def setUp(self):
        super().setUp()
        from models import IssueLink
        from models.native import NativeProjectMember
        self.alpha = self.project('alpha', [f'{GITLAB}/grp/alpha'])
        self.beta = self.project('beta', ['https://github.com/acme/beta'])
        self.db.session.add(IssueLink(
            finding_id=self.alpha.intg_finding.id, tracker_type='gitlab', issue_number='42',
            tracker_project_ref='grp/alpha', issue_url=f'{GITLAB}/grp/alpha/-/issues/42',
            gitlab_issue_iid=42, gitlab_issue_url=f'{GITLAB}/grp/alpha/-/issues/42', status='opened'))
        self.db.session.add(IssueLink(
            finding_id=self.beta.intg_finding.id, tracker_type='jira', issue_number='SEC-7',
            tracker_project_ref='SEC', issue_url='https://jira.example.com/browse/SEC-7', status='closed'))
        self.user('intg-admin', 'admin')
        self.user('intg-sec', 'sec_admin')
        self.user('intg-dev')
        self.user('intg-nobody')
        self.db.session.add(NativeProjectMember(product_id=self.alpha.id, user_id='intg-dev',
                                                access_level='developer'))
        self.db.session.commit()

    def _page(self, uid, query=''):
        response = self.client_as(uid).get(f'/reports/issues{query}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_admin_and_sec_admin_see_every_linked_issue(self):
        for uid in ('intg-admin', 'intg-sec'):
            with self.subTest(uid):
                body = self._page(uid)
                self.assertIn('INTG01 alpha finding', body)
                self.assertIn('INTG01 beta finding', body)

    @staticmethod
    def _option(body, name):
        """Whether the project filter lists `name` (the option text sits on its own line)."""
        return re.search(r'>\s*' + re.escape(name) + r'\s*<', body) is not None

    def test_a_developer_sees_only_the_projects_they_are_granted(self):
        body = self._page('intg-dev')
        self.assertIn('INTG01 alpha finding', body)
        self.assertNotIn('INTG01 beta finding', body)
        self.assertTrue(self._option(body, 'alpha'))
        self.assertFalse(self._option(body, 'beta'))          # not in the project filter either
        self.assertNotIn('beta portfolio', body)
        # Asking for the other project by id does not widen the scope.
        body = self._page('intg-dev', f'?project_id={self.beta.id}')
        self.assertNotIn('INTG01 beta finding', body)
        self.assertNotIn('INTG01 alpha finding', body)

    def test_a_user_with_no_grant_sees_nothing(self):
        body = self._page('intg-nobody')
        self.assertNotIn('INTG01', body)
        self.assertFalse(self._option(body, 'alpha'))
        self.assertFalse(self._option(body, 'beta'))
        self.assertNotIn('alpha portfolio', body)
        self.assertNotIn('beta portfolio', body)

    def test_the_scope_never_collapses_empty_and_none(self):
        from models import User
        from services.access_service import granted_project_scope
        users = {u.id: u for u in self.db.session.query(User).all()}
        self.assertIsNone(granted_project_scope(users['intg-admin']))
        self.assertIsNone(granted_project_scope(users['intg-sec']))
        self.assertEqual(granted_project_scope(users['intg-dev']), [self.alpha.id])
        self.assertEqual(granted_project_scope(users['intg-nobody']), [])

    def test_every_tracker_shows_its_own_icon_number_and_link(self):
        body = self._page('intg-admin')
        self.assertNotIn('#None', body)
        self.assertIn('#SEC-7', body)
        self.assertIn('href="https://jira.example.com/browse/SEC-7"', body)
        self.assertIn('#circle-dot"', body)                   # IssueLink.tracker_icon for jira
        self.assertIn('#42', body)
        self.assertIn(f'href="{GITLAB}/grp/alpha/-/issues/42"', body)
        self.assertIn('#gitlab"', body)


# -- H2 follow-up -----------------------------------------------------------------------------------------------

class IssueReportNavigationTest(_Base):
    """The sidebar link to the Issue Tracking page, and the page's column headers in the reader's language.

    NAV-01 part 2 (K3): the Reports group joined the Analytics section as flat entries."""

    #: The sidebar's own link; the page has links to itself too (the filter form, Clear).
    SIDEBAR_LINK = re.compile(r'<a href="/reports/issues"\s+class="nav-item([^"]*)"([^>]*)>(.*?)</a>', re.S)
    SECTION_TITLE = re.compile(r'<span class="nav-section-title">([^<]*)</span>')
    HEADERS = re.compile(r'<button type="button" class="table-sort-button" data-column="(\d)"[^>]*>\s*'
                         r'<span>([^<]*)</span>')
    # INTG-09 part C: the Tracker column (what the tracker has; "Takip sistemi", docs/i18n-glossary.md).
    ENGLISH = ['Finding', 'Severity', 'Project', 'Assignee', 'Issue', 'Status', 'Tracker', 'Linked At']
    TURKISH = ['Bulgu', 'Önem derecesi', 'Proje', 'Atanan kişi', 'Issue', 'Durum', 'Takip sistemi', 'Bağlanma zamanı']
    ROLES = ('admin', 'sec_admin', 'po', 'user')

    def setUp(self):
        super().setUp()
        for role in self.ROLES:
            self.user(f'nav-{role}', role)
        self.user('nav-tr', 'user').locale = 'tr'
        self.db.session.commit()

    def page(self, uid, path):
        from flask_babel import refresh
        refresh()
        response = self.client_as(uid).get(path)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    @staticmethod
    def text(markup):
        return re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', '', markup)).strip()

    def section_of_the_link(self, body):
        """The title of the sidebar section the link is drawn in."""
        at = self.SIDEBAR_LINK.search(body).start()
        return self.SECTION_TITLE.findall(body[:at])[-1]

    def test_every_signed_in_role_finds_the_page_in_the_sidebar(self):
        """No role test on the link: the page scopes what it shows (H2), so a developer sees their own projects'
        issues and everyone else what their role allows."""
        for role in self.ROLES:
            with self.subTest(role=role):
                body = self.page(f'nav-{role}', '/profile/')
                links = self.SIDEBAR_LINK.findall(body)
                self.assertEqual([self.text(inner) for _classes, _attrs, inner in links], ['Issue tracking'])
                self.assertIn('#list-todo"', links[0][2])
                self.assertNotIn('active', links[0][0])
                self.assertNotIn('aria-current', links[0][1])
                self.assertEqual(self.section_of_the_link(body), 'Analytics')
                self.assertNotIn('reportsSubmenu', body)

    def test_on_the_page_itself_the_link_is_current(self):
        body = self.page('nav-user', '/reports/issues')
        (classes, attrs, _inner), = self.SIDEBAR_LINK.findall(body)
        self.assertIn('active', classes)
        self.assertIn('aria-current="page"', attrs)

    def test_the_column_headers_are_translated(self):
        english = self.page('nav-user', '/reports/issues')
        self.assertEqual(self.HEADERS.findall(english), [(str(i), label) for i, label in enumerate(self.ENGLISH)])
        turkish = self.page('nav-tr', '/reports/issues')
        self.assertEqual(self.HEADERS.findall(turkish), [(str(i), label) for i, label in enumerate(self.TURKISH)])

    def test_the_sidebar_entry_is_translated(self):
        turkish = self.page('nav-tr', '/reports/issues')
        self.assertEqual([self.text(inner) for _classes, _attrs, inner in self.SIDEBAR_LINK.findall(turkish)],
                         ['Issue takibi'])
        self.assertEqual(self.section_of_the_link(turkish), 'Analitik')
        self.assertNotIn('<span class="nav-section-title">Raporlar</span>', turkish)


if __name__ == '__main__':
    unittest.main()
