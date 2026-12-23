"""DAST-20 list fixes: what the Scan definitions list offers on a ZAP (DAST) definition. Against PostgreSQL.

Plan: internal plan DAST-20; owner decision Q2 (maintainers, owners and staff start a DAST scan, developers do
not). Not run on a laptop: the VM runs it.

- **Schedule** and **Run now** show on a ZAP definition to a maintainer, to an administrator and to a security admin
  while ZAP runs on this installation; **Schedule** links to the schedules page with the definition chosen and
  **Run now** goes straight to the DAST run page;
- a developer sees neither button on a ZAP definition (the run page answers 403 to them), and no reason either;
- when ZAP does not run, a maintainer reads the reason instead of the two buttons;
- a repository definition is unchanged: bound to an environment it has no Schedule, open to every environment it has;
- the definition form says where a ZAP definition runs from, not "when the scan runner supports ZAP".
"""
import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('SECOPS_SKIP_DOTENV', '1')

from models import db
from services import scan_definition_service as sds
from tests.test_dast_20c_api_trigger import DastBase

RUN_NOW = 'data-definition-run-now'
SCHEDULE = 'data-definition-schedule-link'
NOT_RUNNING = 'data-definition-not-running'


class ListButtonsTest(DastBase):

    def setUp(self):
        super().setUp()
        self.sec_admin = self.make_user('dast-secadmin', role='sec_admin')
        self.list_url = f'/project/{self.project.id}/scan-definitions'

    def listing(self, user):
        self.login(user.id)
        response = self.client.get(self.list_url)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def row(self, html, definition):
        """The HTML of one definition's row."""
        marker = f'data-definition-id="{definition.id}"'
        start = html.index(marker)
        return html[start:html.index('</tr>', start)]

    def without_zap(self):
        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for key in [key for key in os.environ if key.startswith('MANUAL_SCAN_IMAGE') and 'ZAP' in key]:
            del os.environ[key]

    def test_a_maintainer_gets_schedule_and_run_now_on_a_zap_definition(self):
        row = self.row(self.listing(self.maintainer), self.definition)
        self.assertIn(RUN_NOW, row)
        self.assertIn(f'/scans/dast/run?definition_id={self.definition.id}', row)
        self.assertIn(SCHEDULE, row)
        self.assertIn(f'/scans/schedules?project_id={self.project.id}&amp;definition_id={self.definition.id}', row)
        self.assertNotIn(NOT_RUNNING, row)

    def test_staff_get_them_too(self):
        for user in (self.admin, self.sec_admin):
            with self.subTest(user=user.id):
                row = self.row(self.listing(user), self.definition)
                self.assertIn(RUN_NOW, row)
                self.assertIn(SCHEDULE, row)

    def test_a_developer_gets_neither_and_no_reason(self):
        row = self.row(self.listing(self.developer), self.definition)
        self.assertNotIn(RUN_NOW, row)
        self.assertNotIn(SCHEDULE, row)
        self.assertNotIn(NOT_RUNNING, row)
        self.login(self.developer.id)
        self.assertEqual(self.client.get(f'/scans/dast/run?definition_id={self.definition.id}').status_code, 403)

    def test_without_zap_a_maintainer_reads_why_instead_of_the_buttons(self):
        self.without_zap()
        row = self.row(self.listing(self.maintainer), self.definition)
        self.assertNotIn(RUN_NOW, row)
        self.assertNotIn(SCHEDULE, row)
        self.assertIn(NOT_RUNNING, row)

    def test_without_zap_a_developer_still_reads_nothing(self):
        self.without_zap()
        row = self.row(self.listing(self.developer), self.definition)
        self.assertNotIn(NOT_RUNNING, row)
        self.assertNotIn(RUN_NOW, row)

    def test_a_disabled_zap_definition_offers_nothing(self):
        sds.update_definition(db.session, self.admin, self.definition.id, expected_version=self.definition.version,
                              enabled=False)
        row = self.row(self.listing(self.maintainer), self.definition)
        self.assertNotIn(RUN_NOW, row)
        self.assertNotIn(SCHEDULE, row)
        self.assertNotIn(NOT_RUNNING, row)

    def test_a_repository_definition_is_unchanged(self):
        open_definition = sds.create_definition(db.session, self.admin, project_id=self.project.id, name='trivy-open',
                                                scanner='Trivy', environment_id=None, options={})
        bound = sds.create_definition(db.session, self.admin, project_id=self.project.id, name='trivy-bound',
                                      scanner='Trivy', environment_id=self.environment.id, options={})
        html = self.listing(self.maintainer)
        row = self.row(html, open_definition)
        self.assertIn(RUN_NOW, row)
        self.assertIn(SCHEDULE, row)
        row = self.row(html, bound)
        self.assertIn(RUN_NOW, row)
        self.assertNotIn(SCHEDULE, row)
        row = self.row(self.listing(self.developer), open_definition)
        self.assertIn(RUN_NOW, row)
        self.assertNotIn(SCHEDULE, row)


class FormNoteTest(DastBase):

    def test_the_zap_form_names_where_it_runs_from(self):
        self.login(self.maintainer.id)
        html = self.client.get(f'/project/{self.project.id}/scan-definitions/new?scanner=ZAP').get_data(as_text=True)
        self.assertIn('data-definition-zap-note', html)
        self.assertIn('It runs from Run scan, on a schedule or from CI', html)
        self.assertNotIn('scan runner supports ZAP', html)
