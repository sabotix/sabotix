"""SCANCFG-01 phase 6: what a run from a saved scan definition left out is visible.

Plan: internal plan SCANCFG-01 (phase 6). Not run by the implementer on a laptop: the VM runs it.

- `services/scan_left_out.py` words the stored run settings (the keys of `scan_meta.RUN_SETTING_KEYS`) for the three
  places that show them; a scan without a definition says nothing;
- the manual scan job page has a "Scan definition" block (name, version, what was left out) built from the job's frozen
  snapshot; the definition is linked only for a viewer who may manage it;
- the scan report's method section (PDF and Word) has "Scan definition" and "Left out" rows only when the scan's
  metadata carries the keys: a report without them prints neither (the RPT-06 golden test covers the unchanged text);
- the scan coverage matrix marks a cell whose latest scan left something out, and a later scan without a definition
  clears it.
"""
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.manual_scan_test_utils import ManualScanTestBase  # noqa: E402
from tests.test_rpt_01_scan_report_service import _Base  # noqa: E402
from tests.test_rpt_06_template_base import pages_of  # noqa: E402

DEFINITION_META = {'definition_name': 'ci-default', 'definition_version': 3,
                   'excluded_paths': ['vendor/', 'test/**'], 'excluded_rules': ['generic.secrets.x'],
                   'severity_filter': ['HIGH', 'CRITICAL'], 'ignore_unfixed': True,
                   'extra_args': ['--include-dev-deps']}


class LeftOutTextTestCase(_Base):

    def test_a_scan_without_the_keys_says_nothing(self):
        from services import scan_left_out as left_out
        for settings in (None, {}, {'tool_version': '1'}, {'excluded_paths': []}, {'ignore_unfixed': False}, 'x'):
            with self.subTest(settings=settings):
                self.assertEqual(left_out.lines(settings), [])
                self.assertFalse(left_out.is_narrowing(settings))
                self.assertFalse(left_out.has_any(settings))
                self.assertEqual(left_out.title(settings), '')
        self.assertIsNone(left_out.definition_label({'tool_version': '1'}))

    def test_every_key_has_its_line_in_a_fixed_order(self):
        from services import scan_left_out as left_out
        lines = left_out.lines({**DEFINITION_META, 'excluded_files': ['*.lock'], 'repo_config_ignored': True})
        self.assertEqual(lines, [
            'Paths: vendor/, test/**',
            'Files: *.lock',
            'Rules: generic.secrets.x',
            'Only these severities were reported: HIGH, CRITICAL',
            'Vulnerabilities without a fix were ignored',
            "The repository's own scanner configuration was not used",
            'Extra arguments: --include-dev-deps',
        ])
        self.assertEqual(left_out.definition_label(DEFINITION_META), 'ci-default v3')
        self.assertEqual(left_out.title(DEFINITION_META).splitlines()[0], 'ci-default v3')

    def test_extra_arguments_alone_are_not_a_narrowing_scan(self):
        from services import scan_left_out as left_out
        settings = {'extra_args': ['--include-dev-deps']}
        self.assertFalse(left_out.is_narrowing(settings))
        self.assertTrue(left_out.has_any(settings))
        self.assertTrue(left_out.is_narrowing({'ignore_unfixed': True}))

    def test_a_long_list_is_cut_with_its_count_and_credentials_are_masked(self):
        from services import scan_left_out as left_out
        paths = [f'dir{n}/' for n in range(12)]
        line = left_out.lines({'excluded_paths': paths})[0]
        self.assertIn('dir7/ (+4)', line)
        self.assertNotIn('dir8/', line)
        masked = left_out.lines({'extra_args': ['--password=hunter2']})[0]
        self.assertNotIn('hunter2', masked)

    def test_the_lines_follow_the_language(self):
        from flask_babel import force_locale
        from services import scan_left_out as left_out
        with force_locale('tr'):
            lines = left_out.lines({'excluded_paths': ['vendor/'], 'ignore_unfixed': True})
        self.assertNotEqual(lines[0], 'Paths: vendor/')
        self.assertIn('vendor/', lines[0])
        self.assertNotEqual(lines[1], 'Vulnerabilities without a fix were ignored')


    def test_a_product_template_is_named_as_one_in_the_label_the_title_and_in_turkish(self):
        from flask_babel import force_locale
        from services import scan_left_out as left_out
        meta = {**DEFINITION_META, 'definition_source': 'product'}
        self.assertEqual(left_out.definition_label(meta), 'ci-default v3 (product template)')
        self.assertEqual(left_out.title(meta).splitlines()[0], 'ci-default v3 (product template)')
        # A Project's own definition and every run from before templates carry no key, or another value.
        for source in (None, 'project', ''):
            with self.subTest(source=source):
                self.assertEqual(left_out.definition_label({**DEFINITION_META, 'definition_source': source}),
                                 'ci-default v3')
        with force_locale('tr'):
            label = left_out.definition_label(meta)
        self.assertNotIn('product template', label)
        self.assertIn('ürün şablonu', label)
        self.assertIn('ci-default v3', label)


class ReportMethodSectionTestCase(_Base):

    def with_meta(self, **extra):
        meta = dict(self.new_import.scan_metadata)
        meta.update(extra)
        self.new_import.scan_metadata = meta
        self.db.session.commit()

    def collect(self):
        from services import scan_report_service as svc
        report = svc.enqueue(self.scope(scan_tool=self.fortify, options={'min_severity': 'Info'}), None, self.user)
        data = svc.collect(svc.scope_for_report(report))
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        return data

    def pdf_text(self, data, language='en'):
        from services import scan_report_service as svc
        return '\n'.join(pages_of(svc.render_pdf(data, language)))

    def docx_text(self, data):
        from docx import Document
        from services import scan_report_service as svc
        document = Document(io.BytesIO(svc.render(data, 'en', 'docx')))
        cells = [cell.text for table in document.tables for row in table.rows for cell in row.cells]
        return '\n'.join(cells + [p.text for p in document.paragraphs])

    def test_a_report_without_the_keys_prints_no_such_row(self):
        data = self.collect()
        self.assertNotIn('Left out', self.pdf_text(data))
        self.assertNotIn('Scan definition', self.pdf_text(data))
        self.assertNotIn('Left out', self.docx_text(data))

    def test_a_report_with_the_keys_prints_the_definition_and_what_it_left_out(self):
        self.with_meta(**DEFINITION_META)
        data = self.collect()
        pdf = self.pdf_text(data)
        self.assertIn('Left out', pdf)
        self.assertIn('vendor/', pdf)
        self.assertIn('ci-default v3', pdf)
        docx = self.docx_text(data)
        self.assertIn('Left out', docx)
        self.assertIn('Paths: vendor/, test/**', docx)
        self.assertIn('ci-default v3', docx)

    def test_a_report_from_a_product_template_says_so_in_the_pdf_the_word_file_and_the_stream_view(self):
        from services import scan_report_service as svc
        self.with_meta(**DEFINITION_META, definition_source='product')
        data = self.collect()
        self.assertIn('ci-default v3 (product template)', self.pdf_text(data))
        self.assertIn('ci-default v3 (product template)', self.docx_text(data))
        self.assertEqual(svc._view(data, 'en')['streams'][0]['definition_label'], 'ci-default v3 (product template)')

    def test_the_stream_view_carries_the_lines_and_the_old_stream_none(self):
        from services import scan_report_service as svc
        self.with_meta(**DEFINITION_META)
        view = svc._view(self.collect(), 'en')
        self.assertEqual(view['streams'][0]['definition_label'], 'ci-default v3')
        self.assertEqual(len(view['streams'][0]['left_out']), 5)
        self.new_import.scan_metadata = {'tool_version': '1'}
        self.db.session.commit()
        view = svc._view(self.collect(), 'en')
        self.assertEqual((view['streams'][0]['left_out'], view['streams'][0]['definition_label']), ([], None))


class CoverageChipTestCase(_Base):

    def cell(self):
        from services.coverage_service import get_scan_coverage_matrix
        # The fixture's project has a second environment whose Fortify test has no import: its `created` (now) would
        # be the project cell's latest attempt, so the cell is read for the environment the imports are in.
        rows = [r for r in get_scan_coverage_matrix(self.db.session, environment_id=self.env.id, raise_errors=True,
                                                         with_left_out=True)
                if r['project_id'] == self.project.id]
        self.assertEqual(len(rows), 1)
        return rows[0]['category_status']['SAST']

    def test_a_cell_without_a_definition_has_no_chip(self):
        self.assertIsNone(self.cell()['left_out'])

    def test_a_latest_scan_that_left_something_out_marks_the_cell_and_a_later_plain_scan_clears_it(self):
        import datetime as dt
        from models.native import NativeTestImport
        self.new_import.scan_metadata = {**self.new_import.scan_metadata, **DEFINITION_META}
        self.db.session.commit()
        left_out = self.cell()['left_out']
        self.assertEqual(left_out['excluded_paths'], ['vendor/', 'test/**'])
        self.assertEqual(left_out['definition_name'], 'ci-default')
        later = NativeTestImport(test_id=self.test.id, created=dt.datetime(2026, 8, 20, 9, 0), status='ok',
                                 scan_metadata={'tool_version': '1'})
        self.db.session.add(later)
        self.db.session.commit()
        self.assertIsNone(self.cell()['left_out'])

    def test_extra_arguments_alone_do_not_mark_the_cell(self):
        self.new_import.scan_metadata = {**self.new_import.scan_metadata, 'definition_name': 'x',
                                         'definition_version': 1, 'extra_args': ['--include-dev-deps']}
        self.db.session.commit()
        self.assertIsNone(self.cell()['left_out'])

    def test_a_template_run_names_the_template_in_the_chip_tooltip(self):
        self.new_import.scan_metadata = {**self.new_import.scan_metadata, **DEFINITION_META,
                                         'definition_source': 'product'}
        self.db.session.commit()
        cell = self.cell()['left_out']
        self.assertEqual(cell['definition_source'], 'product')
        text = self.app.jinja_env.filters['left_out_title'](cell)
        self.assertEqual(text.splitlines()[0], 'ci-default v3 (product template)')

    def test_the_filter_words_the_tooltip(self):
        text = self.app.jinja_env.filters['left_out_title'](DEFINITION_META)
        self.assertEqual(text.splitlines()[0], 'ci-default v3')
        self.assertIn('Paths: vendor/, test/**', text)


class JobPageTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Semgrep')
        from models import db
        from models.manual_scan import ScanDefinition
        from utils.audit import system_actor
        self.definition = ScanDefinition(
            project_id=self.project.id, name='trivy-strict', scanner='Trivy', enabled=True, version=3,
            options={'skip_dirs': ['vendor'], 'severity': ['HIGH', 'CRITICAL'], 'ignore_unfixed': True},
            extra_args=['--include-dev-deps'], scope_paths=[])
        db.session.add(self.definition)
        db.session.commit()
        self.job = self.enqueue(definition=self.definition.id, requested_by=self.maintainer,
                                audit_action='manual_scan_enqueued', audit_actor=system_actor('SCANCFG-06 test'))

    def page(self, user_id, job=None):
        self.login(user_id)
        response = self.client.get(f'/scans/{(job or self.job).id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_page_names_the_definition_its_version_and_what_it_left_out(self):
        html = self.page(self.maintainer.id)
        self.assertIn('data-scan-definition-block', html)
        self.assertIn('trivy-strict', html)
        self.assertIn('version 3', html)
        self.assertIn('Paths: vendor', html)
        self.assertIn('Only these severities were reported: HIGH, CRITICAL', html)
        self.assertIn('Vulnerabilities without a fix were ignored', html)
        self.assertIn('Extra arguments: --include-dev-deps', html)

    def test_a_run_from_a_projects_own_definition_does_not_say_product_template(self):
        self.assertNotIn('product template', self.page(self.maintainer.id))

    def test_a_run_from_a_product_template_says_so_and_the_project_page_link_stays(self):
        from models import db
        from models.manual_scan import ScanDefinition
        from utils.audit import system_actor
        template = ScanDefinition(
            product_type_id=self.portfolio.id, project_id=None, name='trivy-template', scanner='Trivy', enabled=True,
            version=2, options={'skip_dirs': ['docs']}, extra_args=[], scope_paths=[])
        db.session.add(template)
        db.session.commit()
        from models.native import NativeEnvironment
        staging = NativeEnvironment(name='Staging', product_id=self.project.id,
                                    source_code_management_uri=self.environment.source_code_management_uri)
        db.session.add(staging)
        db.session.commit()
        job = self.enqueue(definition=template.id, requested_by=self.maintainer, environment=staging,
                           audit_action='manual_scan_enqueued', audit_actor=system_actor('SCANCFG-02 test'))
        self.assertEqual(job.config_snapshot['definition_source'], 'product')
        html = self.page(self.maintainer.id, job)
        self.assertIn('trivy-template', html)
        self.assertIn('version 2', html)
        self.assertIn('(product template)', html)
        self.assertIn('Paths: docs', html)
        self.assertIn('/scan-definitions', html)

    def test_a_maintainer_gets_the_link_and_a_read_only_viewer_does_not(self):
        self.assertIn('/scan-definitions', self.page(self.maintainer.id))
        manager = self.make_user('user-manager', role='manager')
        html = self.page(manager.id)
        self.assertIn('trivy-strict', html)
        self.assertNotIn('/scan-definitions', html)

    def test_a_deleted_definition_is_still_named_but_not_linked(self):
        from datetime import datetime, timezone
        from models import db
        self.definition.deleted_at = datetime.now(timezone.utc).replace(tzinfo=None)
        db.session.commit()
        html = self.page(self.maintainer.id)
        self.assertIn('trivy-strict', html)
        self.assertNotIn('/scan-definitions', html)

    def test_a_job_without_a_definition_has_no_block(self):
        from models import db
        self.job.definition_id = None
        self.job.definition_version = None
        self.job.config_snapshot = {key: value for key, value in self.job.config_snapshot.items()
                                    if not key.startswith('definition_')}
        db.session.commit()
        self.assertNotIn('data-scan-definition-block', self.page(self.maintainer.id))


if __name__ == '__main__':
    unittest.main()
