"""LIC-01 part 2: the licence views (`/project/<id>/licences`, `/oss-licence-policy/packages` and its CSV, the verdict
badge on a licence finding). Plan: internal plan LIC-01 (K2 a, K4 a, K5 a). Not the product licence.

Run with `vm_pytest.sh --guard-lite <wt> lic01-p2 tests/test_lic_01_pages.py tests/test_lic_01_budget.py
tests/test_lic_01_policy.py -q -n 2`.

- project page: every licence package with its verdict, sorted deny, review, not in the list, allow; a row imported
  before migration 249 (no `license_name`) reads the same as a new one; the match is by the whole name, in any letter
  case; a closed or non-licence finding is not listed; one row per package, environment and licence; an environment id of
  another project is no scope; an empty policy says so and shows no verdict; no licence finding says so;
- installation list and CSV: only deny and review, `?verdict=` narrows (anything else is a 400), no policy says so; the
  CSV carries the same rows, neutralises a formula cell, is refused whole above `EXPORT_MAX_ROWS` (413, no audit row),
  and is audited once; for an administrator (None), a user with no grant ([]) and a user with a grant on one project the
  two show the projects `granted_project_scope` names and no others;
- the badge: on the finding page and in the findings list only when a policy exists; a licence not in the list says
  so; a verdict never changes the finding's status, severity or SLA (K2 a).
"""
import csv
import io
import os
import re
import sys
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.lic_support import ADMIN, GRANTED, PLAIN, LicBase

POLICY = {'GPL-3.0-only': 'deny', 'LGPL-2.1-only': 'review', 'MIT': 'allow'}


def attr_values(html, attribute):
    """The values of `data-<attribute>="..."` on the rows, in page order."""
    return re.findall(rf'data-licence-row[^>]*? {attribute}="([^"]*)"', html)


class ProjectPageTest(LicBase):

    def page(self, user=ADMIN, project=None, **query):
        return self.client_as(user).get(f'/project/{project or self.project1}/licences', query_string=query)

    def fill(self):
        self.licence_finding('readline', '8.1', 'GPL-3.0-only')
        self.licence_finding('glibc', '2.35', 'LGPL-2.1-only', category='reciprocal')
        self.licence_finding('express', '4.18', 'MIT', category='permissive')
        self.licence_finding('some-lib', '1.0', 'Unknown license', category='unknown')

    def test_each_package_shows_its_verdict_sorted_deny_review_unlisted_allow(self):
        self.policy(POLICY)
        self.fill()
        html = self.page().get_data(as_text=True)
        self.assertEqual(attr_values(html, 'data-package'), ['readline', 'glibc', 'some-lib', 'express'])
        self.assertEqual(attr_values(html, 'data-verdict'), ['deny', 'review', 'unlisted', 'allow'])
        self.assertIn('data-count-deny>1<', html)
        self.assertIn('data-count-unlisted>1<', html)

    def test_a_row_without_the_column_reads_the_same_as_a_new_one_and_any_letter_case_matches(self):
        self.policy(POLICY)
        self.licence_finding('old-readline', '1.0', 'GPL-3.0-only', legacy=True)
        self.licence_finding('new-readline', '1.0', 'gpl-3.0-ONLY')
        html = self.page().get_data(as_text=True)
        self.assertEqual(sorted(zip(attr_values(html, 'data-package'), attr_values(html, 'data-verdict'))),
                         [('new-readline', 'deny'), ('old-readline', 'deny')])

    def test_a_closed_finding_and_a_vulnerability_are_not_listed(self):
        self.policy(POLICY)
        self.licence_finding('closed-pkg', '1.0', 'GPL-3.0-only', active=False)
        self.licence_finding('vuln-pkg', '1.0', 'GPL-3.0-only', tags=['sca'])
        self.licence_finding('open-pkg', '1.0', 'GPL-3.0-only')
        html = self.page().get_data(as_text=True)
        self.assertEqual(attr_values(html, 'data-package'), ['open-pkg'])

    def test_one_row_per_package_environment_and_licence(self):
        self.policy(POLICY)
        self.licence_finding('twice', '1.0', 'GPL-3.0-only')
        self.licence_finding('twice', '1.0', 'GPL-3.0-only')
        other = self.environment('Release', self.project1)
        self.licence_finding('twice', '1.0', 'GPL-3.0-only', env=other)
        html = self.page().get_data(as_text=True)
        self.assertEqual(attr_values(html, 'data-package'), ['twice', 'twice'])

    def test_an_environment_scope_narrows_and_a_foreign_environment_is_no_scope(self):
        self.policy(POLICY)
        other = self.environment('Release', self.project1)
        self.licence_finding('main-pkg', '1.0', 'GPL-3.0-only')
        self.licence_finding('release-pkg', '1.0', 'GPL-3.0-only', env=other)
        self.licence_finding('foreign-pkg', '1.0', 'GPL-3.0-only', env=self.env2)
        narrowed = self.page(environment_id=other).get_data(as_text=True)
        self.assertEqual(attr_values(narrowed, 'data-package'), ['release-pkg'])
        foreign = self.page(environment_id=self.env2).get_data(as_text=True)
        self.assertEqual(sorted(attr_values(foreign, 'data-package')), ['main-pkg', 'release-pkg'])
        self.assertNotIn('foreign-pkg', foreign)

    def test_an_empty_policy_says_so_and_shows_no_verdict(self):
        self.fill()
        html = self.page().get_data(as_text=True)
        self.assertIn('data-policy-empty', html)
        self.assertNotIn('data-oss-licence-verdict', html)
        self.assertNotIn('data-count-deny', html)
        self.assertEqual(len(attr_values(html, 'data-package')), 4)
        self.assertIn('data-policy-config-link', html)  # an administrator is offered the policy page

    def test_the_policy_link_is_for_staff_only(self):
        self.fill()
        html = self.page(user='inv_viewer').get_data(as_text=True)
        self.assertIn('data-policy-empty', html)
        self.assertNotIn('data-policy-config-link', html)

    def test_no_licence_finding_says_what_the_page_cannot_tell(self):
        self.policy(POLICY)
        html = self.page().get_data(as_text=True)
        self.assertIn('data-no-licence-findings', html)
        self.assertIn('--scanners license', html)

    def test_the_page_changes_no_finding(self):
        from models.native import NativeFinding
        self.policy(POLICY)
        finding = self.licence_finding('readline', '8.1', 'GPL-3.0-only', severity='Medium')
        self.page()
        self.db.session.expire_all()
        row = self.db.session.get(NativeFinding, finding.id)
        self.assertEqual((row.severity, row.active, row.false_p, row.risk_accepted, row.out_of_scope),
                         ('Medium', True, False, False, False))

    def test_access_is_the_project_pages(self):
        self.policy(POLICY)
        self.licence_finding('readline', '8.1', 'GPL-3.0-only')
        self.assertEqual(self.page(user='inv_viewer').status_code, 200)
        self.assertEqual(self.page(user=PLAIN).status_code, 200)  # the viewer baseline of the project page
        self.assertEqual(self.client_as(ADMIN).get('/project/99999999/licences').status_code, 404)
        self.assertEqual(self.app.test_client().get(f'/project/{self.project1}/licences').status_code, 302)

    def test_the_project_page_links_here_and_carries_the_environment(self):
        response = self.client_as(ADMIN).get(f'/project/{self.project1}', query_string={'environment_id': self.env1})
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        link = re.search(r'<a href="([^"]*)"[^>]*data-project-licences-link', html)
        self.assertIsNotNone(link)
        self.assertEqual(link.group(1).replace('&amp;', '&'),
                         f'/project/{self.project1}/licences?environment_id={self.env1}')


class PackagesTest(LicBase):

    def setUp(self):
        super().setUp()
        self.policy(POLICY)

    def page(self, user=ADMIN, **query):
        return self.client_as(user).get('/oss-licence-policy/packages', query_string=query)

    def export(self, user=ADMIN, **query):
        return self.client_as(user).get('/oss-licence-policy/packages.csv', query_string=query)

    def table(self, response):
        return list(csv.reader(io.StringIO(response.get_data(as_text=True))))

    def fill(self):
        self.licence_finding('readline', '8.1', 'GPL-3.0-only')
        self.licence_finding('glibc', '2.35', 'LGPL-2.1-only', category='reciprocal')
        self.licence_finding('express', '4.18', 'MIT', category='permissive')
        self.licence_finding('some-lib', '1.0', 'Unknown license', category='unknown')
        self.licence_finding('legacy-readline', '1.0', 'GPL-3.0-only', legacy=True, env=self.env2)

    def test_only_deny_and_review_are_listed_deny_first(self):
        self.fill()
        html = self.page().get_data(as_text=True)
        self.assertEqual(attr_values(html, 'data-package'), ['readline', 'legacy-readline', 'glibc'])
        self.assertEqual(attr_values(html, 'data-verdict'), ['deny', 'deny', 'review'])

    def test_a_verdict_narrows_and_anything_else_is_a_400(self):
        self.fill()
        self.assertEqual(attr_values(self.page(verdict='review').get_data(as_text=True), 'data-package'), ['glibc'])
        self.assertEqual(attr_values(self.page(verdict='deny').get_data(as_text=True), 'data-verdict'), ['deny', 'deny'])
        self.assertEqual(self.page(verdict='allow').status_code, 400)
        self.assertEqual(self.export(verdict='bogus').status_code, 400)

    def test_no_policy_says_so_and_lists_nothing(self):
        from sqlalchemy import text
        self.fill()
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM n_oss_licence_policy'))
        html = self.page().get_data(as_text=True)
        self.assertIn('data-policy-empty', html)
        self.assertEqual(attr_values(html, 'data-package'), [])
        self.assertNotIn('data-oss-licence-verdict', html)
        self.assertEqual(len(self.table(self.export())), 1)  # the header only

    def test_a_policy_of_allow_rows_only_lists_nothing_and_is_not_an_empty_policy(self):
        from sqlalchemy import text
        self.fill()
        with self.db.engine.begin() as conn:
            conn.execute(text("DELETE FROM n_oss_licence_policy WHERE verdict <> 'allow'"))
        html = self.page().get_data(as_text=True)
        self.assertNotIn('data-policy-empty', html)
        self.assertIn('data-no-denied-packages', html)

    def test_the_csv_is_the_page_rows_with_a_header_and_one_audit_row(self):
        day = date.today() - timedelta(days=1)
        self.licence_finding('readline', '8.1', 'GPL-3.0-only', scan_day=day)
        self.licence_finding('glibc', '2.35', 'LGPL-2.1-only', category='reciprocal', scan_day=day)
        response = self.export()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, 'text/csv')
        self.assertRegex(response.headers['Content-Disposition'],
                         r'^attachment; filename="oss-licence-packages-\d{8}\.csv"$')
        self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
        self.assertIn('no-store', response.headers['Cache-Control'])
        table = self.table(response)
        self.assertEqual(table[0], ['Project', 'Environment', 'Package', 'Version', 'Licence', 'Trivy category',
                                    'Verdict', 'Policy note', 'Scanner', 'Last seen'])
        self.assertEqual(table[1:], [
            ['s01-one', 'Main', 'readline', '8.1', 'GPL-3.0-only', 'forbidden', 'deny', 'GPL-3.0-only note',
             'Trivy Scan', day.isoformat()],
            ['s01-one', 'Main', 'glibc', '2.35', 'LGPL-2.1-only', 'reciprocal', 'review', 'LGPL-2.1-only note',
             'Trivy Scan', day.isoformat()]])
        rows = self.audit_rows('oss_licence_packages_export')
        self.assertEqual(len(rows), 1)
        user, target_type, target_id, detail = rows[0]
        self.assertEqual((user, target_type, target_id), (ADMIN, 'oss_licence_policy', None))
        self.assertEqual(detail, 'verdict=deny,review; 2 rows; scope: all projects')

    def test_a_cell_that_starts_like_a_formula_is_neutralised(self):
        self.licence_finding('=cmd-pkg', '1.0', 'GPL-3.0-only')
        self.assertEqual(self.table(self.export())[1][2], "'=cmd-pkg")

    def test_a_result_above_the_limit_is_a_413_on_the_page_and_the_file_and_is_not_audited(self):
        from services import oss_licence_policy_service as svc
        self.fill()
        with patch.object(svc, 'EXPORT_MAX_ROWS', 2):
            page = self.page()
            response = self.export()
        self.assertEqual(page.status_code, 413)
        self.assertNotIn('data-licence-row', page.get_data(as_text=True))
        self.assertEqual((response.status_code, response.get_json()['error'], response.get_json()['limit']),
                         (413, 'too_large', 2))
        self.assertEqual(self.audit_rows('oss_licence_packages_export'), [])

    def test_paging_slices_the_sorted_rows(self):
        from services import oss_licence_policy_service as svc
        for i in range(5):
            self.licence_finding(f'pkg-{i}', '1.0', 'GPL-3.0-only')
        with patch.object(svc, 'PAGE_SIZE', 2):
            first = attr_values(self.page().get_data(as_text=True), 'data-package')
            third = attr_values(self.page(page=3).get_data(as_text=True), 'data-package')
        self.assertEqual((first, third), (['pkg-0', 'pkg-1'], ['pkg-4']))

    def test_the_installation_list_ignores_a_project_the_exclusion_policy_hides(self):
        self.licence_finding('visible', '1.0', 'GPL-3.0-only')
        self.licence_finding('hidden', '1.0', 'GPL-3.0-only', env=self.env2)
        from services.project_policy_service import ProjectPolicyService
        # The portfolio is excluded; the project named in the included list stays (the policy's own override).
        with patch.object(ProjectPolicyService, 'get_exclusion_settings',
                          return_value=(['S01Portfolio'], ['s01-one'])):
            html = self.page().get_data(as_text=True)
        self.assertEqual(attr_values(html, 'data-package'), ['visible'])


class ScopeParityTest(LicBase):
    """The page and the file show the projects `granted_project_scope` names and no others (the style of
    tests/test_findings_scope_parity.py and INV-01 part 2)."""

    def setUp(self):
        super().setUp()
        self.policy(POLICY)
        self.licence_finding('one-pkg', '1.0', 'GPL-3.0-only', env=self.env1)
        self.licence_finding('two-pkg', '1.0', 'GPL-3.0-only', env=self.env2)
        self.names = {'s01-one': self.project1, 's01-two': self.project2}

    def scope_of(self, user_id):
        from models import User
        from services.access_service import granted_project_scope
        scope = granted_project_scope(self.db.session.get(User, user_id))
        return set(self.names.values()) if scope is None else set(scope) & set(self.names.values())

    def seen(self, user_id):
        client = self.client_as(user_id)
        page = client.get('/oss-licence-policy/packages').get_data(as_text=True)
        export = client.get('/oss-licence-policy/packages.csv').get_data(as_text=True)
        return ({int(p) for p in re.findall(r'data-licence-row data-project-id="(\d+)"', page)},
                {self.names[row[0]] for row in list(csv.reader(io.StringIO(export)))[1:]})

    def test_each_view_shows_exactly_the_granted_scope(self):
        for user_id in (ADMIN, PLAIN, GRANTED):
            expected = self.scope_of(user_id)
            self.assertEqual(self.seen(user_id), (expected, expected), user_id)

    def test_the_three_users_really_differ(self):
        self.assertEqual(self.scope_of(ADMIN), {self.project1, self.project2})
        self.assertEqual(self.scope_of(PLAIN), set())
        self.assertEqual(self.scope_of(GRANTED), {self.project1})

    def test_the_viewer_baseline_is_not_a_grant_here(self):
        client = self.client_as(PLAIN)
        self.assertEqual(client.get(f'/project/{self.project2}/licences').status_code, 200)
        self.assertEqual(self.seen(PLAIN), (set(), set()))
        self.assertEqual(len(list(csv.reader(io.StringIO(
            client.get('/oss-licence-policy/packages.csv').get_data(as_text=True))))), 1)


class BadgeTest(LicBase):

    def finding_page(self, finding):
        response = self.client_as(ADMIN).get(f'/finding/{finding.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_finding_page_names_the_verdict_and_an_unlisted_licence(self):
        self.policy(POLICY)
        deny = self.licence_finding('readline', '8.1', 'GPL-3.0-only')
        review = self.licence_finding('glibc', '2.35', 'LGPL-2.1-only', category='reciprocal')
        allow = self.licence_finding('express', '4.18', 'MIT', category='permissive')
        unlisted = self.licence_finding('some-lib', '1.0', 'Unknown license', category='unknown', legacy=True)
        for finding, expected in ((deny, 'deny'), (review, 'review'), (allow, 'allow'), (unlisted, 'unlisted')):
            self.assertEqual(re.findall(r'data-oss-licence-verdict="(\w+)"', self.finding_page(finding)), [expected])

    def test_no_policy_no_badge(self):
        finding = self.licence_finding('readline', '8.1', 'GPL-3.0-only')
        self.assertNotIn('data-oss-licence-verdict', self.finding_page(finding))

    def test_a_vulnerability_has_no_badge(self):
        self.policy(POLICY)
        finding = self.licence_finding('vuln-pkg', '1.0', 'GPL-3.0-only', tags=['sca'])
        self.assertNotIn('data-oss-licence-verdict', self.finding_page(finding))

    def test_the_findings_list_shows_the_verdict_of_a_licence_finding_only(self):
        self.policy(POLICY)
        self.licence_finding('readline', '8.1', 'GPL-3.0-only')
        self.licence_finding('vuln-pkg', '1.0', 'GPL-3.0-only', tags=['sca'], title='CVE-2024-1 in vuln-pkg')
        response = self.client_as(ADMIN).get('/findings', query_string={'status': 'all'})
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(re.findall(r'data-oss-licence-verdict="deny"', html)), 2)  # table row and mobile card
        self.assertEqual(len(re.findall(r'data-oss-licence-verdict=', html)), 2)

    def test_the_findings_list_has_no_badge_without_a_policy(self):
        self.licence_finding('readline', '8.1', 'GPL-3.0-only')
        html = self.client_as(ADMIN).get('/findings', query_string={'status': 'all'}).get_data(as_text=True)
        self.assertNotIn('data-oss-licence-verdict', html)

    def test_the_verdict_changes_no_finding(self):
        from models.native import NativeFinding
        self.policy(POLICY)
        finding = self.licence_finding('readline', '8.1', 'GPL-3.0-only', severity='Medium')
        self.finding_page(finding)
        self.client_as(ADMIN).get('/findings', query_string={'status': 'all'})
        self.db.session.expire_all()
        row = self.db.session.get(NativeFinding, finding.id)
        self.assertEqual((row.severity, row.active, row.false_p, row.risk_accepted, row.out_of_scope, row.duplicate),
                         ('Medium', True, False, False, False, False))
