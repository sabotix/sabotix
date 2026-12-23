"""UPG-01 part 2: the upgrade plan page, its CSV and the project page's button (internal plan UPG-01).

The page is `services/upgrade_plan_service.build` made visible: one row per package (UPG-01-UX, tests/test_upg_01_ux.py)
with its installed versions as chips, its target, what it closes (by severity, KEV) and a note when the plan cannot say. These tests pin what the part adds: the
environment scope (a foreign `?environment_id=` is ignored), the project page's access rules (viewer, exclusion
policy, signed out), the open INTG-12 group issue shown on its row (never one from a closed group or another
version), the CSV (header, rows, refusal above `CSV_MAX_ROWS` with no audit row, the audit row, formula-safe cells)
and the button, which carries the selected environment.

Run with `vm_pytest.sh --guard-lite <wt> <label> tests/test_upg_01_page.py -q -n 2`.
"""
import csv
import io
import os
import re
import sys
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import test_upg_01_upgrade_plan_service as service_tests

LOG4J = service_tests.LOG4J
ROW = re.compile(r'data-upgrade-row data-package="([^"]*)" data-installed="([^"]*)" data-target="([^"]*)"')


class PageCase(service_tests.PlanCase):

    def get(self, user=None, suffix='upgrade-plan', project_id=None, **query):
        """GET `/project/<id>/<suffix>` as `user` (the admin by default); an empty suffix is the project page."""
        client = self.client_for(user or self.admin)
        path = f'/project/{project_id or self.ensure_project()}' + (f'/{suffix}' if suffix else '')
        return client.get(path, query_string=query)

    def rows_in(self, html):
        return ROW.findall(html)

    def viewer(self):
        from models import User
        from models.native import NativeProjectMember
        user = User(id='upg01-viewer', name='Viewer Person', email='upg01-viewer@example.com')
        user.role = 'user'
        self.db.session.add(user)
        self.db.session.flush()
        self.db.session.add(NativeProjectMember(product_id=self.ensure_project(), user_id=user.id,
                                                access_level='viewer'))
        self.db.session.commit()
        return user

    def log4j_scenario(self):
        self.advisory('CVE-2021-44228', LOG4J, '2.15.0')
        self.advisory('CVE-2021-45105', LOG4J, '2.17.0')
        self.maven('CVE-2021-44228', 'Critical', kev_listed=True)
        self.maven('CVE-2021-45105', 'High')
        self.maven('CVE-2021-44832', 'Medium', mitigation='2.17.1')
        self.maven('CVE-2021-99999', 'Low')                       # no known fix

    def second_environment_test(self):
        """A second environment of the project and its test: (environment id, test id)."""
        from models.native import NativeTest
        test_id = self.other_environment('prod')
        return self.db.session.get(NativeTest, test_id).environment_id, test_id

    def foreign_environment(self):
        """An environment of another project: its id."""
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        portfolio = NativeProduct(name='upg01 other portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name='upg01-other-project', prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='foreign', product_id=project.id)
        self.db.session.add(env)
        self.db.session.commit()
        return env.id

    def issue_group(self, row, *, state='open', number='42', link_state='linked', name=None, version=None):
        """An INTG-12 group of `row`'s component and version, with its issue; the group."""
        from models.dashboard import IssueLink
        from models.native import NativeIssueGroup
        from services.issue_group_service import group_key
        name, version = name or row.name, version or row.installed
        group = NativeIssueGroup(project_id=self.project_id, group_key=group_key(name, version), component_name=name,
                                 component_version=version, state=state, member_count=1)
        self.db.session.add(group)
        self.db.session.flush()
        self.db.session.add(IssueLink(finding_id=None, group_id=group.id, tracker_type='gitlab', issue_number=number,
                                      tracker_project_ref='grp/app', status='opened', link_state=link_state,
                                      issue_url=f'https://gitlab.example.com/grp/app/-/issues/{number}'))
        self.db.session.commit()
        return group


class RenderTest(PageCase):

    def test_a_row_shows_installed_target_and_what_it_closes(self):
        self.log4j_scenario()
        response = self.get()
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertEqual(self.rows_in(html), [(LOG4J, '2.14.1', '2.17.1')])
        self.assertIn('data-upgrade-closes="3"', html)
        self.assertIn('data-upgrade-kev="1"', html)
        self.assertIn('1 finding has no known fix', html)
        self.assertIn('data-upgrade-note="partial"', html)
        self.assertIn('4 open findings', html)

    def test_a_package_with_no_known_fix_says_so_and_comes_last(self):
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.npm('CVE-2022-0001', 'Low')
        self.npm('CVE-2022-0009', 'Critical', component='no-fix-lib')
        html = self.get().get_data(as_text=True)
        self.assertEqual([row[0] for row in self.rows_in(html)], ['left-pad', 'no-fix-lib'])
        self.assertIn('No known fix', html)
        self.assertIn('data-target=""', html)

    def test_an_unreadable_version_order_is_a_note_and_has_no_target(self):
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.advisory('CVE-2022-0003', 'left-pad', 'not-a-version', ecosystem='npm', advisory_id='GHSA-cccc-aaaa-bbbb')
        self.npm('CVE-2022-0001')
        self.npm('CVE-2022-0003')
        html = self.get().get_data(as_text=True)
        self.assertEqual(self.rows_in(html), [('left-pad', '1.0.0', '')])
        self.assertIn('data-upgrade-note="unorderable"', html)
        self.assertIn('Version order could not be read', html)

    def test_an_empty_scope_says_there_is_nothing_to_upgrade(self):
        html = self.get().get_data(as_text=True)
        self.assertIn('data-upgrade-plan-empty', html)
        self.assertEqual(self.rows_in(html), [])
        self.assertNotIn('data-upgrade-plan-csv', html)

    def test_a_scope_too_large_to_build_says_so(self):
        self.npm('CVE-2022-0001')
        self.npm('CVE-2022-0002')
        with patch('services.upgrade_plan_service.MAX_FINDINGS', 1):
            html = self.get().get_data(as_text=True)
        self.assertIn('upgrade-plan-truncated', html)
        self.assertIn('more than 1 open package findings', html)
        self.assertNotIn('data-upgrade-plan-empty', html)

    def test_a_page_of_rows_is_a_slice_of_the_plan(self):
        for i in range(3):
            self.npm(f'CVE-2022-10{i}', component=f'lib-{i}')
        with patch('routes.upgrade_plan.PAGE_SIZE', 2):
            first = self.get().get_data(as_text=True)
            second = self.get(page=2).get_data(as_text=True)
            beyond = self.get(page=99).get_data(as_text=True)
        self.assertEqual(len(self.rows_in(first)), 2)
        self.assertEqual(len(self.rows_in(second)), 1)
        self.assertEqual(self.rows_in(beyond), self.rows_in(second))

    def test_the_findings_link_goes_to_the_project_page_search_and_keeps_the_environment(self):
        self.npm('CVE-2022-0001')
        html = self.get(environment_id=self.environment_id).get_data(as_text=True)
        self.assertIn(f'/project/{self.project_id}?q=left-pad&amp;environment_id={self.environment_id}', html)


class EnvironmentScopeTest(PageCase):

    def test_the_selected_environment_narrows_the_rows_and_drops_the_environments_from_the_chips(self):
        env2, test2 = self.second_environment_test()
        self.npm('CVE-2022-0001', component='in-env-one')
        self.npm('CVE-2022-0002', component='in-env-two', test_id=test2)
        whole = self.get().get_data(as_text=True)
        scoped = self.get(environment_id=env2).get_data(as_text=True)
        self.assertEqual(sorted(row[0] for row in self.rows_in(whole)), ['in-env-one', 'in-env-two'])
        self.assertEqual([row[0] for row in self.rows_in(scoped)], ['in-env-two'])
        self.assertIn('1.0.0 · env', whole)
        self.assertIn('1.0.0 · prod', whole)
        self.assertNotIn('1.0.0 · ', scoped)

    def test_an_environment_of_another_project_is_ignored(self):
        self.npm('CVE-2022-0001', component='mine')
        foreign = self.foreign_environment()
        html = self.get(environment_id=foreign).get_data(as_text=True)
        self.assertEqual([row[0] for row in self.rows_in(html)], ['mine'])
        self.assertNotIn('foreign', html)


class AccessTest(PageCase):

    def test_a_viewer_of_the_project_reads_the_page_and_the_csv(self):
        self.npm('CVE-2022-0001')
        viewer = self.viewer()
        self.assertEqual(self.get(viewer).status_code, 200)
        self.assertEqual(self.get(viewer, 'upgrade-plan.csv').status_code, 200)

    def test_a_developer_of_the_project_reads_it_too(self):
        self.assertEqual(self.get(self.people['developer']).status_code, 200)

    def test_a_person_without_a_grant_gets_what_the_project_page_gives(self):
        from models import User
        outsider = User(id='upg01-outsider', name='Outsider', email='upg01-outsider@example.com')
        outsider.role = 'user'
        self.db.session.add(outsider)
        self.db.session.commit()
        self.app.config['FINDINGS_SERVICE'] = self.real_findings_service
        expected = self.get(outsider, suffix='').status_code
        self.assertEqual(self.get(outsider).status_code, expected)
        self.assertEqual(self.get(outsider, 'upgrade-plan.csv').status_code, expected)

    def test_an_unknown_project_is_a_404(self):
        self.assertEqual(self.get(project_id=999999).status_code, 404)
        self.assertEqual(self.get(suffix='upgrade-plan.csv', project_id=999999).status_code, 404)

    def test_a_project_the_exclusion_policy_hides_is_a_404(self):
        self.npm('CVE-2022-0001')
        hidden = SimpleNamespace(is_excluded=True)
        with patch('services.project_policy_service.ProjectPolicyService.evaluate_project', return_value=hidden):
            self.assertEqual(self.get().status_code, 404)
            self.assertEqual(self.get(suffix='upgrade-plan.csv').status_code, 404)

    def test_a_signed_out_visitor_is_sent_to_sign_in(self):
        project_id = self.ensure_project()
        for suffix in ('upgrade-plan', 'upgrade-plan.csv'):
            response = self.app.test_client().get(f'/project/{project_id}/{suffix}')
            self.assertEqual(response.status_code, 302)
            self.assertNotIn('upgrade-plan', response.headers['Location'].split('?')[0])


class IssueLinkTest(PageCase):

    def row(self):
        return self.only_row(self.plan())

    def test_an_open_group_issue_of_the_same_package_and_version_is_linked(self):
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.npm('CVE-2022-0001')
        self.issue_group(self.row())
        html = self.get().get_data(as_text=True)
        self.assertIn('href="https://gitlab.example.com/grp/app/-/issues/42"', html)
        self.assertIn('GitLab #42', html)

    def test_a_closed_group_another_version_and_another_package_are_not_linked(self):
        self.npm('CVE-2022-0001')
        row = self.row()
        self.issue_group(row, state='closed', number='41')
        self.issue_group(row, version='9.9.9', number='43')
        self.issue_group(row, name='another-package', number='44')
        html = self.get().get_data(as_text=True)
        for number in ('41', '43', '44'):
            self.assertNotIn(f'/issues/{number}', html)
        self.assertEqual(self.rows_in(html), [('left-pad', '1.0.0', '')])

    def test_a_group_of_another_project_is_not_linked(self):
        self.npm('CVE-2022-0001')
        group = self.issue_group(self.row())
        from models.native import NativeIssueGroup
        group.project_id = self.foreign_project()
        self.db.session.commit()
        self.assertNotIn('/issues/42', self.get().get_data(as_text=True))
        self.assertEqual(self.db.session.query(NativeIssueGroup).count(), 1)

    def foreign_project(self):
        from models.native import NativeProduct, NativeProject
        portfolio = NativeProduct(name='upg01 other portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name='upg01-other-project', prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.commit()
        return project.id

    def test_the_page_never_opens_an_issue(self):
        from models.dashboard import IssueLink
        from models.native import NativeIssueGroup
        self.npm('CVE-2022-0001')
        self.get()
        self.get(suffix='upgrade-plan.csv')
        self.assertEqual(self.db.session.query(NativeIssueGroup).count(), 0)
        self.assertEqual(self.db.session.query(IssueLink).count(), 0)


class CsvTest(PageCase):

    def read(self, response):
        return list(csv.reader(io.StringIO(response.get_data(as_text=True))))

    def test_the_csv_carries_the_pages_rows(self):
        self.log4j_scenario()
        self.npm('CVE-2022-0009', component='no-fix-lib')
        response = self.get(suffix='upgrade-plan.csv')
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.headers['Content-Type'].startswith('text/csv'))
        self.assertIn('upgrade-plan-intg02c-project-', response.headers['Content-Disposition'])
        self.assertTrue(response.headers['Content-Disposition'].rstrip('"').endswith('.csv'))
        rows = self.read(response)
        from routes.upgrade_plan import CSV_COLUMNS
        self.assertEqual(rows[0], list(CSV_COLUMNS))
        body = [dict(zip(rows[0], line)) for line in rows[1:]]
        self.assertEqual([row['Package'] for row in body], [LOG4J, 'no-fix-lib'])
        log4j = body[0]
        self.assertEqual((log4j['Installed'], log4j['Target'], log4j['Closes'], log4j['KEV']), ('2.14.1', '2.17.1', '3', '1'))
        self.assertEqual((log4j['Critical'], log4j['High'], log4j['Medium'], log4j['Low']), ('1', '1', '1', '0'))
        self.assertEqual((log4j['Unknown fix'], log4j['Note'], log4j['Environments']), ('1', 'Some findings have no known fix', 'env'))
        self.assertEqual((body[1]['Target'], body[1]['Note']), ('', 'No known fix'))

    def test_the_csv_follows_the_environment_scope_and_carries_the_issue_address(self):
        env2, test2 = self.second_environment_test()
        self.npm('CVE-2022-0001', component='in-env-one')
        self.npm('CVE-2022-0002', component='in-env-two', test_id=test2)
        self.issue_group(self.only_row(self.plan(environment_id=env2)), number='77')
        rows = self.read(self.get(suffix='upgrade-plan.csv', environment_id=env2))
        body = [dict(zip(rows[0], line)) for line in rows[1:]]
        self.assertEqual([row['Package'] for row in body], ['in-env-two'])
        self.assertEqual(body[0]['Issue'], 'https://gitlab.example.com/grp/app/-/issues/77')
        self.assertEqual(body[0]['Environments'], 'prod')

    def test_a_cell_that_starts_like_a_formula_is_quoted(self):
        self.sca_finding('=cmd|calc', '1.0.0', cve='CVE-2022-0001', tags=['ecosystem:npm'])
        rows = self.read(self.get(suffix='upgrade-plan.csv'))
        self.assertEqual(dict(zip(rows[0], rows[1]))['Package'], "'=cmd|calc")

    def test_an_export_is_audited_and_a_refused_one_is_not(self):
        self.npm('CVE-2022-0001')
        self.get(suffix='upgrade-plan.csv')
        audits = self.audits('upgrade_plan_export')
        self.assertEqual(len(audits), 1)
        self.assertEqual((audits[0].target_type, audits[0].target_id), ('project', str(self.project_id)))
        self.assertIn('1 rows', audits[0].detail)
        self.assertIn('all environments', audits[0].detail)
        self.get(suffix='upgrade-plan.csv', environment_id=self.environment_id)
        self.assertIn(f'environment {self.environment_id}', self.audits('upgrade_plan_export')[-1].detail)

    def test_a_plan_above_the_row_limit_is_refused_whole_and_not_audited(self):
        self.npm('CVE-2022-0001', component='one')
        self.npm('CVE-2022-0002', component='two')
        with patch('services.upgrade_plan_service.CSV_MAX_ROWS', 1):
            response = self.get(suffix='upgrade-plan.csv')
            page = self.get().get_data(as_text=True)
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.get_json()['error'], 'too_large')
        self.assertEqual(response.get_json()['limit'], 1)
        self.assertEqual(self.audits('upgrade_plan_export'), [])
        self.assertNotIn('data-upgrade-plan-csv', page)

    def test_a_scope_too_large_to_build_is_refused_too(self):
        self.npm('CVE-2022-0001', component='one')
        self.npm('CVE-2022-0002', component='two')
        with patch('services.upgrade_plan_service.MAX_FINDINGS', 1):
            response = self.get(suffix='upgrade-plan.csv')
        self.assertEqual(response.status_code, 413)
        self.assertEqual(self.audits('upgrade_plan_export'), [])


class ProjectPageButtonTest(PageCase):

    def test_the_project_page_links_here_and_carries_the_environment(self):
        self.npm('CVE-2022-0001')
        self.app.config['FINDINGS_SERVICE'] = self.real_findings_service
        scoped = self.client_for(self.admin).get(f'/project/{self.project_id}',
                                                 query_string={'environment_id': self.environment_id})
        self.assertEqual(scoped.status_code, 200)
        html = scoped.get_data(as_text=True)
        self.assertIn('data-project-upgrade-plan-link', html)
        self.assertIn(f'/project/{self.project_id}/upgrade-plan?environment_id={self.environment_id}', html)
        whole = self.client_for(self.admin).get(f'/project/{self.project_id}').get_data(as_text=True)
        self.assertIn(f'href="/project/{self.project_id}/upgrade-plan"', whole)
