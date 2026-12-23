"""RUNSCAN-02: a Run scan stream reads as its scanner plus a "Run scan" badge (display only).

The stored identity (`Manual Scan (<scanner>)`, service `manual-scan`) never changes: the helper only decides what a
page prints, the badge says who started the run and links to its scan page, and the filters, the grouping keys, the
exports and the API keep reading the stored title.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta
from html import unescape
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import run_scan_display as rsd  # noqa: E402
from tests import pg_support  # noqa: E402


def _eager(message, **params):
    """flask_babel.gettext without a catalogue: the msgid, filled in."""
    return message % params if params else message


def _job(**fields):
    base = dict(id=41, requested_by_id='user-1', requested_by_actor_type='human', requested_by_name='Ayse Demir',
                requested_by_email='ayse@example.test', requested_by_token_prefix=None, definition_id=None)
    base.update(fields)
    return SimpleNamespace(**base)


class RunScanDisplayRulesTest(unittest.TestCase):
    """The helper's rules, with no database."""

    def test_a_run_scan_title_reads_as_the_scanner(self):
        self.assertEqual(rsd.run_scan_scanner('Manual Scan (Trivy)'), 'Trivy')
        self.assertEqual(rsd.run_scan_scanner('Manual Scan (OSV-Scanner)'), 'OSV-Scanner')
        self.assertIsNone(rsd.run_scan_scanner('Trivy Scan'))
        self.assertIsNone(rsd.run_scan_scanner('DAST checkout'))
        self.assertIsNone(rsd.run_scan_scanner(None))

    def test_the_tool_name_wins_over_the_scanner_inside_the_title(self):
        self.assertEqual(rsd.display_stream_title('Manual Scan (Semgrep)', 'Semgrep SARIF'), 'Semgrep SARIF')
        self.assertEqual(rsd.display_stream_title('Manual Scan (Semgrep)'), 'Semgrep')
        self.assertEqual(rsd.display_stream_title('Manual Scan (Semgrep)', '  '), 'Semgrep')

    def test_any_other_title_is_shown_as_stored(self):
        self.assertEqual(rsd.display_stream_title('Trivy Scan', 'Trivy Scan'), 'Trivy Scan')
        self.assertEqual(rsd.display_stream_title('DAST checkout', 'ZAP Scan'), 'DAST checkout')
        self.assertIsNone(rsd.display_stream_title(None, 'Trivy Scan'))

    def test_the_channel_or_the_tag_makes_an_import_a_run_scan_one(self):
        self.assertTrue(rsd.is_run_scan_import('manual_scan_callback'))
        self.assertTrue(rsd.is_run_scan_import(None, ['manual-scan', 'manual-scan-job-3']))
        self.assertFalse(rsd.is_run_scan_import('api_v2', ['ci']))
        self.assertFalse(rsd.is_run_scan_import(None, None))

    def test_the_tooltip_names_the_person_the_token_or_the_schedule(self):
        with patch.object(rsd, 'gettext', _eager):
            self.assertEqual(rsd.trigger_text(_job()), 'Scan #41, started by Ayse Demir.')
            self.assertEqual(rsd.trigger_text(_job(requested_by_name=None)),
                             'Scan #41, started by ayse@example.test.')
            self.assertEqual(rsd.trigger_text(_job(requested_by_name=None, requested_by_email=None)), 'Scan #41.')
            self.assertEqual(rsd.trigger_text(_job(requested_by_id='api:7', requested_by_actor_type='api_token',
                                                   requested_by_token_prefix='sk_ab12')),
                             'Scan #41, started by API token sk_ab12...')
            self.assertEqual(rsd.trigger_text(_job(requested_by_id='api:7', requested_by_actor_type='api_token')),
                             'Scan #41, started by an API token.')
            self.assertEqual(rsd.trigger_text(_job(requested_by_id='schedule:3', requested_by_actor_type='system')),
                             'Scan #41, started by a schedule.')
            self.assertEqual(rsd.trigger_text(_job(), 'nightly'),
                             'Scan #41, started by Ayse Demir. Definition: nightly.')

    def test_late_stream_rows_get_the_scanner_name_and_the_plain_badge_flag(self):
        rows = [{'test_title': 'Manual Scan (Trivy)', 'service': 'manual-scan', 'tool_name': 'Trivy Scan',
                 'label': 'Manual Scan (Trivy) / manual-scan'},
                {'test_title': 'Trivy Scan', 'service': 'api', 'tool_name': 'Trivy Scan', 'label': 'Trivy Scan / api'}]
        rsd.attach_run_scan_streams(rows)
        self.assertEqual([r['is_run_scan'] for r in rows], [True, False])
        self.assertEqual([r['display_label'] for r in rows], ['Trivy Scan / manual-scan', 'Trivy Scan / api'])
        self.assertEqual(rows[0]['label'], 'Manual Scan (Trivy) / manual-scan', 'the stored label is untouched')


class RunScanBadgePagesTest(unittest.TestCase):
    """The project page's panels and the finding page, against a real schema."""

    def setUp(self):
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        from app import create_app
        from services.migration_service import run_migrations

        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        run_migrations(self.app)
        from models import db
        self.db = db
        self.addCleanup(db.session.remove)

        from models.dashboard import User
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool
        pt = NativeProduct(name='Type RS02')
        db.session.add(pt)
        db.session.flush()
        self.project = NativeProject(name='Prod RS02', prod_type_id=pt.id)
        db.session.add(self.project)
        db.session.flush()
        self.env = NativeEnvironment(name='dev', product_id=self.project.id)
        db.session.add(self.env)
        self.trivy = NativeScanTool(name='Trivy Scan')
        self.dc = NativeScanTool(name='Dependency Check Scan')
        db.session.add_all([self.trivy, self.dc])
        admin = User(id='rs02admin', name='Admin', email='rs02admin@test.com')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.commit()
        self.now = datetime(2026, 12, 9, 12, 0, 0)
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(admin.id)
            sess['_fresh'] = True

    # -- data ----------------------------------------------------------------------------------------------------

    def ci_import(self, title='OWASP Dependency Check', days_ago=0):
        from models.native import NativeTest, NativeTestImport
        test = NativeTest(environment_id=self.env.id, scan_tool_id=self.dc.id, title=title, service='app',
                          branch_tag='dev', tags=[])
        self.db.session.add(test)
        self.db.session.flush()
        imp = NativeTestImport(test_id=test.id, created=self.now - timedelta(days=days_ago), import_channel='api_v2')
        self.db.session.add(imp)
        self.db.session.commit()
        return imp

    def run_scan_import(self, *, job_fields=None, definition_name=None, days_ago=0):
        """A Run scan import (channel, tags, the stored title) with the job and the receipt that link it."""
        from models.manual_scan import ManualScanJob, ManualScanReport, ManualScanTask, ScanDefinition
        from models.native import NativeTest, NativeTestImport
        s = self.db.session
        test = NativeTest(environment_id=self.env.id, scan_tool_id=self.trivy.id, title='Manual Scan (Trivy)',
                          service='manual-scan', branch_tag='main', tags=['manual-scan', 'manual-scan-job-1'])
        s.add(test)
        s.flush()
        imp = NativeTestImport(test_id=test.id, created=self.now - timedelta(days=days_ago),
                               import_channel='manual_scan_callback')
        s.add(imp)
        fields = dict(requested_by_id='user-1', requested_by_actor_type='human', requested_by_name='Ayse Demir',
                      requested_by_email='ayse@example.test')
        fields.update(job_fields or {})
        if definition_name:
            definition = ScanDefinition(project_id=self.project.id, name=definition_name, scanner='Trivy')
            s.add(definition)
            s.flush()
            fields['definition_id'] = definition.id
        job = ManualScanJob(environment_id=self.env.id, project_id=self.project.id, ref='main', commit_sha='a' * 40,
                            status=ManualScanJob.STATUS_SUCCEEDED, **fields)
        s.add(job)
        s.flush()
        task = ManualScanTask(job_id=job.id, scanner='Trivy')
        s.add(task)
        s.flush()
        s.add(ManualScanReport(job_id=job.id, task_id=task.id, attempt=0, report_kind='trivy-json',
                               checksum_sha256='0' * 64, status='imported', result_test_import_id=imp.id))
        s.commit()
        return imp, job

    def project_raw_html(self):
        """The page as the browser receives it: attribute and text escaping still in place."""
        response = self.client.get(f'/project/{self.project.id}?environment_id={self.env.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def project_html(self):
        """The page with entities decoded, for assertions on the words a reader sees."""
        return unescape(self.project_raw_html())

    # -- the helper against the database ---------------------------------------------------------------------------

    def test_attach_gives_a_run_scan_row_its_job_and_leaves_a_ci_row_alone(self):
        from services.findings_service import FindingsService
        imp, job = self.run_scan_import(definition_name='nightly')
        ci = self.ci_import()
        rows = FindingsService(self.db.session).get_stream_coverage(self.project.id, environment_id=self.env.id)
        rsd.attach_run_scan(self.db.session, rows)
        by_id = {r['id']: r for r in rows}

        run_row, ci_row = by_id[imp.id], by_id[ci.id]
        self.assertTrue(run_row['is_run_scan'])
        self.assertEqual(run_row['run_scan']['job_id'], job.id)
        self.assertIn('Ayse Demir', run_row['run_scan']['title'])
        self.assertIn('nightly', run_row['run_scan']['title'])
        self.assertEqual(run_row['display_name'], 'Trivy Scan')
        self.assertEqual(run_row['test_title'], 'Manual Scan (Trivy)', 'the stored title stays the identity')
        self.assertFalse(ci_row['is_run_scan'])
        self.assertIsNone(ci_row['run_scan'])
        self.assertEqual(ci_row['display_name'], 'OWASP Dependency Check')

    def test_a_page_with_no_run_scan_costs_no_extra_statement(self):
        from services.findings_service import FindingsService
        from tests import sql_counter
        self.ci_import()
        rows = FindingsService(self.db.session).get_stream_coverage(self.project.id, environment_id=self.env.id)
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            rsd.attach_run_scan(self.db.session, rows)
        self.assertEqual(len(seen), 0)

    # -- the project page ------------------------------------------------------------------------------------------

    def test_the_coverage_panel_and_the_history_show_the_tool_and_the_badge(self):
        imp, job = self.run_scan_import(job_fields={'requested_by_name': 'Ayse <b>Demir</b>'})
        self.ci_import()
        html = self.project_html()

        panel = html[html.index('Scan coverage'):html.index('Each scan stream by its latest import.')]
        self.assertIn('Trivy Scan', panel)
        self.assertNotIn('Manual Scan (Trivy)', panel)
        self.assertEqual(panel.count('data-run-scan-badge'), 1, 'only the Run scan stream carries the badge')
        self.assertIn(f'scans/{job.id}"', panel)
        self.assertIn(f'Scan #{job.id}, started by Ayse', panel)
        # The name is user-controlled markup. `html` is entity-decoded (a reader's view), where the text is bound to be
        # found; what must hold is the page as sent: the name escaped in the tooltip and never present as a tag.
        raw = self.project_raw_html()
        self.assertNotIn('Ayse <b>Demir</b>', raw, 'a name in the tooltip is escaped')
        self.assertNotIn('<b>Demir</b>', raw)
        self.assertIn('started by Ayse &lt;b&gt;Demir&lt;/b&gt;.', raw)
        history = html[html.index('Detailed Import History'):]
        self.assertNotIn('Manual Scan (Trivy)', history)
        self.assertIn('data-run-scan-badge', history)

    def test_an_api_token_run_names_the_token_prefix(self):
        self.run_scan_import(job_fields={'requested_by_id': 'api:9', 'requested_by_actor_type': 'api_token',
                                         'requested_by_name': 'ci-bot', 'requested_by_token_prefix': 'sk_ab12'})
        self.assertIn('started by API token sk_ab12...', self.project_html())

    # -- the finding page ------------------------------------------------------------------------------------------

    def test_the_finding_page_marks_a_run_scan_observation_and_hides_the_stored_title(self):
        from models.native import NativeFinding, NativeFindingObservation
        imp, job = self.run_scan_import()
        finding = NativeFinding(test_id=imp.test_id, title='CVE-2026-0001 in lib', severity='High', active=True,
                                date=date(2026, 12, 9), tags=[])
        self.db.session.add(finding)
        self.db.session.flush()
        self.db.session.add(NativeFindingObservation(
            test_import_id=imp.id, finding_id=finding.id, test_id=imp.test_id, environment_id=self.env.id,
            scan_tool_id=self.trivy.id, test_title='Manual Scan (Trivy)', service='manual-scan', outcome='new',
            observed_at=self.now))
        self.db.session.commit()

        response = self.client.get(f'/finding/{finding.id}')
        self.assertEqual(response.status_code, 200)
        html = unescape(response.get_data(as_text=True))

        self.assertNotIn('<span class="text-muted small d-block">Manual Scan (Trivy)</span>', html)
        # One badge in the header (the latest observation came from Run scan) and one on the observation row.
        self.assertEqual(html.count(f'data-run-scan-badge="{job.id}"'), 2)
        self.assertIn(f'scans/{job.id}"', html)


if __name__ == '__main__':
    unittest.main()
