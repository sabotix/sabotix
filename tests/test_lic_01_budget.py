"""LIC-01 part 2: the SQL budget of the licence views (internal plan LIC-01 section 5).

The number of SELECTs per load must not grow with the data: every request is measured with a few licence findings and
with many, and must issue the same number of statements, so a query per row (an N+1) or a policy read per row fails
here. The policy is read once per request: the finding page and the findings list read `n_oss_licence_policy` exactly
once when a licence finding is on them and not at all otherwise (the findings list's own ceiling, tests/test_perf_findings_all.py,
holds for a page with no licence finding).

Counts are taken without the application cache (`CACHE=None`), the strict repeatable bound.

Measured 2026-10-23 on the test VM (the 0.8.23 integration tree), the same with 4 and with 44 licence findings per
project: the project page 12 for an administrator (12 with an environment) and 17 (18) for a project viewer; the
installation list 9 / 12; its CSV 4 / 6; the policy page 7 (administrator).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import sql_counter
from tests.lic_support import ADMIN, LicBase

VIEWER = 'inv_viewer'
USERS = (ADMIN, VIEWER)
POLICY = {'GPL-3.0-only': 'deny', 'LGPL-2.1-only': 'review', 'MIT': 'allow'}

#: The measured maximum of each view over the users and scopes measured (see the module docstring).
CEILING = {'project_licences': 18, 'packages': 12, 'packages_csv': 6, 'config': 7}


class LicenceBudgetTest(LicBase):

    def setUp(self):
        super().setUp()
        self.app.config['CACHE'] = None
        self.policy(POLICY)

    def fill(self, count, offset=0):
        """`count` licence findings in each of the two projects, across the three verdicts and an unlisted licence."""
        licences = ('GPL-3.0-only', 'LGPL-2.1-only', 'MIT', 'Unknown license')
        for i in range(offset, offset + count):
            for env in (self.env1, self.env2):
                self.licence_finding(f'pkg-{i}', f'{i}.0', licences[i % len(licences)], env=env,
                                     legacy=(i % 2 == 0))

    def selects(self, user, path, **query):
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            response = self.client_as(user).get(path, query_string=query)
        self.assertEqual(response.status_code, 200, path)
        return len(seen), [s for s in seen if 'n_oss_licence_policy' in s]

    def measure(self):
        pages = {
            'project_licences': (f'/project/{self.project1}/licences', {}),
            'project_licences_env': (f'/project/{self.project1}/licences', {'environment_id': self.env1}),
            'packages': ('/oss-licence-policy/packages', {}),
            'packages_csv': ('/oss-licence-policy/packages.csv', {}),
        }
        counts, policy_reads = {}, {}
        for page, (path, query) in pages.items():
            for user in USERS:
                counts[(page, user)], reads = self.selects(user, path, **query)
                policy_reads[(page, user)] = len(reads)
        return counts, policy_reads

    def test_the_views_stay_within_their_ceilings_and_do_not_grow_with_the_data(self):
        self.fill(4)
        small, small_reads = self.measure()
        self.fill(40, offset=4)
        large, large_reads = self.measure()
        self.assertEqual(small, large, 'the statement count grew with the data: a query per row')
        self.assertEqual(small_reads, large_reads)
        for (page, user), count in large.items():
            key = 'project_licences' if page.startswith('project_licences') else page
            self.assertLessEqual(count, CEILING[key], f'{page} as {user}: {count} SELECTs: {large}')

    def test_each_view_reads_the_policy_once(self):
        self.fill(4)
        _counts, reads = self.measure()
        self.assertEqual(set(reads.values()), {1}, reads)

    def test_the_policy_page_stays_within_its_ceiling(self):
        self.fill(4)
        count, reads = self.selects(ADMIN, '/config/oss-licence-policy')
        self.assertLessEqual(count, CEILING['config'], f'{count} SELECTs')
        self.assertEqual(len(reads), 1)

    def test_an_empty_policy_reads_no_more_than_a_full_one(self):
        from sqlalchemy import text
        self.fill(4)
        full, _ = self.measure()
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM n_oss_licence_policy'))
        empty, _ = self.measure()
        for key, count in empty.items():
            self.assertLessEqual(count, full[key], key)

    # -- the badge ------------------------------------------------------------------------------------------------------

    def test_the_finding_page_reads_the_policy_once_for_a_licence_finding_and_not_for_a_vulnerability(self):
        licence = self.licence_finding('readline', '8.1', 'GPL-3.0-only')
        vulnerability = self.licence_finding('vuln-pkg', '1.0', 'GPL-3.0-only', tags=['sca'])
        _count, licence_reads = self.selects(ADMIN, f'/finding/{licence.id}')
        _count, vulnerability_reads = self.selects(ADMIN, f'/finding/{vulnerability.id}')
        self.assertEqual((len(licence_reads), len(vulnerability_reads)), (1, 0))

    def test_the_findings_list_reads_the_policy_once_whatever_the_number_of_licence_findings(self):
        def render():
            return self.selects(ADMIN, '/findings', status='all')

        before, before_reads = render()
        self.assertEqual(len(before_reads), 0, 'a page with no licence finding does not read the policy')
        self.fill(3)
        small, small_reads = render()
        self.fill(30, offset=3)
        large, large_reads = render()
        self.assertEqual((len(small_reads), len(large_reads)), (1, 1))
        self.assertEqual(small, large, 'the findings page grew a statement per licence finding')
