"""SCANCFG-01 phase 4: the SQL budget of the scan definitions pages (internal plan SCANCFG-01).

The number of SELECTs a page issues must not grow with the data: the same requests are measured with a few definitions
and with many (more rows, more revisions), and must issue the same number of statements, so a query per row (an N+1: an
environment name, an actor, a summary read from the database) fails here. Counts are taken without the application
cache (`CACHE=None`).

Each measurement is printed (`-s`, no `-n`: `SCANCFG-04 budget ...`). The ceilings in `CEILING` are the maximum measured
on the VM (2026-10-23, SCANCFG-02 part 2, with templates, overrides and opt-outs among the rows) and are raised only
with a line in the plan saying what the page now reads. SCANCFG-03 (2026-10-23, measured on the VM with runs and a
schedule among the rows): the list +2 (the last runs, the Project's schedule), the edit pages +2 (the runs, the
schedules), the run form +1 (the Project's schedule, for "saving one here replaces it"), the schedule form +1 (the measurement now has a schedule, whose definition's name
it reads), and two
new keys: `run_now` (the run form with the definition fixed) and `project` (the project page, whose Scan menu counts
the definitions in one statement); see internal plan SCANCFG-03.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from datetime import datetime

from models import db
from models.manual_scan import ManualScanJob, ScanSchedule
from models.native import NativeEnvironment, NativeProductMember, NativeProjectMember
from services import scan_definition_service as sds
from tests import sql_counter
from tests.manual_scan_test_utils import ManualScanTestBase

#: Measured ceilings (see the module docstring). Pages: the project's list, the new / edit form, the history, the run
#: form (with its picker) and the schedule form (with its picker).
# ONBOARD-01-F1: `new`, `edit`, `tnew` and `tedit` +1: the bundled Semgrep rules' text asks the dispatch mode
# (`manual_scan_service.bundled_rules_may_be_missing`; internal plan ONBOARD-01).
CEILING = {'list': 23, 'new': 13, 'edit': 16, 'history': 11, 'schedules': 33,
           # `run_form` 52 -> 53 (OSS-01 part 4h): the runner namespace has no default any more, so the form's readiness
           # block reads `MANUAL_SCAN_NAMESPACE` once (the `namespace` row of `scan_readiness_service.check_readiness`;
           # the request memo makes every later read of it free). Before, a Trivy-only form on an installation whose
           # cluster cannot be reached never read it.
           # 53 -> 54 (RUNNER-01 part 1.5): the readiness block reads `MANUAL_SCAN_DISPATCH_MODE` once, to know whether
           # it draws the direct path's rows or the runner row (`scan_readiness_service.check_readiness`).
           'run_form': 54,
           # SCANCFG-02 part 2: the Product's template list / form / history.
           'tlist': 11, 'tnew': 9, 'tedit': 12, 'thistory': 7,
           # SCANCFG-03: the run form opened by "Run now" (the definition fixed) and the project page, whose Scan menu
           # counts the definitions (one statement, whatever their number).
           'run_now': 57, 'project': 100}


class ScanDefinitionBudgetTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.app.config['CACHE'] = None
        self.admin = self.make_user('user-admin', role='admin')
        self.viewer = self.make_user('user-viewer')
        db.session.add(NativeProjectMember(product_id=self.project.id, user_id=self.viewer.id, access_level='viewer'))
        self.product_viewer = self.make_user('user-pviewer')
        db.session.add(NativeProductMember(product_type_id=self.portfolio.id, user_id=self.product_viewer.id,
                                           access_level='viewer'))
        self.second = NativeEnvironment(name='Second', product_id=self.project.id,
                                        source_code_management_uri='https://gitlab.example.com/secops/second')
        db.session.add(self.second)
        db.session.commit()
        self.base = f'/project/{self.project.id}/scan-definitions'
        self.made = 0

    def fill(self, count):
        """`count` more definitions, half of them bound to an environment, each edited once (two revisions)."""
        for _ in range(count):
            self.made += 1
            definition = sds.create_definition(
                db.session, self.maintainer, project_id=self.project.id, name=f'def-{self.made}', scanner='Trivy',
                options={'skip_dirs': [f'dir-{self.made}'], 'ignore_unfixed': True}, scope_paths=['svc'],
                environment_id=self.environment.id if self.made % 2 else None)
            sds.update_definition(db.session, self.maintainer, definition.id, extra_args=['--parallel', '2'])
            # SCANCFG-03: every definition has run (twice), and the first one is scheduled, so the list's last-run
            # and next-run columns and the edit page's runs read data from the first measurement on.
            for status in ('failed', 'succeeded'):
                db.session.add(ManualScanJob(environment_id=self.environment.id, project_id=self.project.id,
                                             status=status, requested_by_id=self.maintainer.id, ref='main',
                                             commit_sha='a' * 40, definition_id=definition.id, definition_version=2))
            if self.made == 1:
                db.session.add(ScanSchedule(project_id=self.project.id, product_id=self.portfolio.id, enabled=True,
                                            cadence='daily', local_time='04:00', scanners=['Trivy'],
                                            scope_paths=['svc'], definition_id=definition.id,
                                            next_run_at=datetime(2030, 1, 1)))
            db.session.commit()
            # SCANCFG-02: a Product template per round, overridden by a Project row in rounds 1, 4, 7, ... and turned
            # off in the Project (an opt-out row) in rounds 2, 5, 8, ..., so the inherited section and the pickers
            # read all three states from the first measurement on.
            template = sds.create_definition(db.session, self.admin, product_type_id=self.portfolio.id,
                                             name=f'tpl-{self.made}', scanner='Gitleaks',
                                             options={'exclude_paths': [f'dir-{self.made}']})
            sds.update_definition(db.session, self.admin, template.id, scope_paths=['svc'])
            if self.made % 3 == 1:
                sds.create_definition(db.session, self.maintainer, project_id=self.project.id, name=template.name,
                                      scanner='Gitleaks', options={'exclude_paths': ['mine']})
            elif self.made % 3 == 2:
                sds.opt_out_of_template(db.session, self.maintainer, self.project.id, template.id)

    def selects(self, user_id, path, **query):
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['_user_id'] = user_id
            session['_fresh'] = True
        with sql_counter.statements(db.engine, kinds=('select', 'with')) as seen:
            response = client.get(path, query_string=query)
        self.assertEqual(response.status_code, 200, path)
        return len(seen)

    def measure(self, definition_id):
        run = {'environment_id': self.environment.id, 'project_id': self.project.id}
        templates = f'/product/{self.portfolio.id}/scan-templates'
        template_id = sds.list_templates(db.session, self.portfolio.id)[0].id
        return {
            ('tlist', 'admin'): self.selects(self.admin.id, templates),
            ('tlist', 'viewer'): self.selects(self.product_viewer.id, templates),
            ('tnew', 'admin'): self.selects(self.admin.id, templates + '/new', scanner='Gitleaks'),
            ('tedit', 'admin'): self.selects(self.admin.id, f'{templates}/{template_id}/edit'),
            ('thistory', 'admin'): self.selects(self.admin.id, f'{templates}/{template_id}/history'),
            **self.measure_project_pages(definition_id, run)}

    def measure_project_pages(self, definition_id, run):
        return {
            ('list', 'admin'): self.selects(self.admin.id, self.base),
            ('list', 'viewer'): self.selects(self.viewer.id, self.base),
            ('new', 'admin'): self.selects(self.admin.id, self.base + '/new', scanner='Semgrep'),
            ('edit', 'admin'): self.selects(self.admin.id, f'{self.base}/{definition_id}/edit'),
            ('history', 'admin'): self.selects(self.admin.id, f'{self.base}/{definition_id}/history'),
            ('run_form', 'maintainer'): self.selects(self.maintainer.id, '/scans/run', **run),
            ('schedules', 'maintainer'): self.selects(self.maintainer.id, '/scans/schedules',
                                                      project_id=self.project.id),
            ('run_now', 'maintainer'): self.selects(self.maintainer.id, '/scans/run', definition_id=definition_id,
                                                    **run),
            ('project', 'viewer'): self.selects(self.viewer.id, f'/project/{self.project.id}'),
            ('project', 'admin'): self.selects(self.admin.id, f'/project/{self.project.id}'),
        }

    def test_the_pages_stay_within_their_ceilings_and_do_not_grow_with_the_data(self):
        self.fill(2)
        first = sds.list_definitions(db.session, self.project.id)[0].id
        small = self.measure(first)
        self.fill(25)
        large = self.measure(first)
        self.assertEqual(small, large, 'the statement count grew with the data: a query per row')
        for (page, _user), count in large.items():
            self.assertLessEqual(count, CEILING[page], f'{page}: {count} SELECTs; all: {sorted(large.items())}')

    def test_an_empty_project_reads_no_more_than_one_with_a_list(self):
        empty = self.selects(self.admin.id, self.base)
        self.assertLessEqual(empty, CEILING['list'])
