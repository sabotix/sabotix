"""CIH-01: the SQL budget of the CI upload health page (internal plan CIH-01 section 5).

The number of SELECTs per load is the page's own ceiling, and it must not grow with the data: the same requests are
measured on a small and on a larger installation (more projects, scanners, imports, refusals and a late stream) and
must issue the same number of statements, so a query per row (an N+1) fails here.

Counts are taken without the application cache (`CACHE=None`): the strict, repeatable upper bound. The ceiling is the
measured maximum over the users and filters below, raised only with a line in the plan saying what the page now reads.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import sql_counter
from tests.cih_support import DC, GITLEAKS, TRIVY, ZAP, CihBase

#: The most SELECTs a request may issue in this file's dataset (measured 2026-10-23, see the plan's progress note):
#: the page's own statements are the imports, the refusals, the scanner catalogue, the freshness fallback setting, the
#: late-stream settings and its query (and its three name lookups when a stream is late); the rest is the shared
#: chrome (session user, settings, app user, grants).
#: Part 2 added the project page and the CSV. The page also reads the warnings (one more statement); the project page
#: reads the project, its environments and the environment check besides. Measured 2026-10-23 on the test VM (the 0.8.23
#: integration tree), the same on the small and the large data: the page 19 (administrator), 17 (manager), 21 (project
#: owner); the project page 13 / 14 with an environment (administrator), 18 / 19 (owner); the CSV 14 (administrator),
#: 15 (owner). Each ceiling is the measured maximum.
CEILING = {'page': 21, 'project': 19, 'csv': 15}


class UploadHealthBudgetTest(CihBase):

    def fill(self, projects):
        """`projects` more projects of two environments each, with imports of four scanners, refusals and one late
        stream; the one-grant user owns them all."""
        from models.native import NativeEnvironment, NativeProject, NativeProjectMember
        base = self.db.session.query(NativeProject).count()
        portfolio_id = self.db.session.get(NativeProject, self.project1).prod_type_id
        for i in range(projects):
            project = NativeProject(name=f'cih-extra-{base}-{i}', prod_type_id=portfolio_id)
            self.db.session.add(project)
            self.db.session.flush()
            envs = [NativeEnvironment(name=f'E{n}', product_id=project.id) for n in (1, 2)]
            self.db.session.add_all(envs)
            self.db.session.add(NativeProjectMember(product_id=project.id, user_id='cih_owner',
                                                    access_level='owner'))
            self.db.session.commit()
            for tool in (TRIVY, DC, GITLEAKS, ZAP):
                self.imported(tool, 1 + i, env=envs[0].id)
                self.imported(tool, 9 + i, 'incomplete', env=envs[1].id)
                self.refused(tool, days_ago=1, project=project.id, env=envs[0].id)
            self.refused('Nonesuch Scan', days_ago=2, project=project.id)
            for days in range(14, 5, -1):
                self.imported(TRIVY, days, env=envs[1].id, title='nightly')
        self.refused('Gitleaks Scan', days_ago=1, project=None, product_name=f'Ghost{base}', project_name='g')

    def selects(self, user_id, path='/operations/uploads', **query):
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            response = self.client(user_id).get(path, query_string=query)
        self.assertEqual(response.status_code, 200)
        return len(seen)

    def measure(self):
        return {(user, label): self.selects(user, **query)
                for user in ('cih_admin', 'cih_manager', 'cih_owner')
                for label, query in (('all', {}), ('problems', {'problems': '1'}),
                                     ('project', {'product_id': self.project1}), ('page2', {'page': 2}))}

    def test_the_page_stays_within_its_ceiling_and_does_not_grow_with_the_data(self):
        self.fill(1)
        small = self.measure()
        self.fill(8)
        large = self.measure()
        worst = max(list(small.values()) + list(large.values()))
        self.assertEqual(small, large, 'the statement count grew with the data: a query per row')
        self.assertLessEqual(worst, CEILING['page'], f'{worst} SELECTs: {large}')

    def fill_warnings(self):
        """Warning rows (CIH-01 part 2) on top of `fill`: they must not add a statement per row either."""
        from models.native import NativeProject
        for project in self.db.session.query(NativeProject).all():
            for tool in (TRIVY, GITLEAKS):
                self.refused(tool, days_ago=1, project=project.id, status=200, code='warning:source_root',
                             detail=None)

    def measure_other(self):
        out = {}
        for user in ('cih_admin', 'cih_owner'):
            out[(user, 'project')] = self.selects(user, f'/project/{self.project1}/uploads')
            out[(user, 'project_env')] = self.selects(user, f'/project/{self.project1}/uploads',
                                                      environment_id=self.env1)
            out[(user, 'csv')] = self.selects(user, '/operations/uploads.csv')
        return out

    def test_the_project_page_and_the_csv_stay_within_their_ceilings_and_do_not_grow_with_the_data(self):
        self.fill(1)
        self.fill_warnings()
        small = self.measure_other()
        self.fill(8)
        self.fill_warnings()
        large = self.measure_other()
        self.assertEqual(small, large, 'the statement count grew with the data: a query per row')
        worst_project = max(v for (user, label), v in large.items() if label.startswith('project'))
        worst_csv = max(v for (user, label), v in large.items() if label == 'csv')
        self.assertLessEqual(worst_project, CEILING['project'], f'{large}')
        self.assertLessEqual(worst_csv, CEILING['csv'], f'{large}')

    def test_an_installation_with_no_uploads_reads_no_more_than_one_with_many(self):
        empty = self.measure()
        self.assertLessEqual(max(empty.values()), CEILING['page'], f'{empty}')
