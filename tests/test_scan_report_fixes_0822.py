"""Five fixes to the scan report found in SR-2026-000001 (2026-10-22).

1. The approval block is a sign-off block: a note says Reviewed by / Approved by are completed by hand and the cells
   carry lines to write on.
2. A scanner whose report has no version of itself (Trivy's JSON) says why its version is "not recorded".
3. A scan stream prints once (its newest run, with the number of runs covered), and a stream that stopped while its
   scanner went on under another title or service is marked as an older stream.
4. A dependency finding (`sca` / `os-package`) is OWASP Top 10 2025 A03 by what it is, the standards page's rule.
5. An NVD text's unfilled `[FIXED_VERSION]` is filled from the finding's own fix, or its sentence dropped; the stored
   text is untouched.

PostgreSQL (`pg_support`), the real models and the real templates; the world is the RPT-01 test's, extended.
"""
import datetime as dt
import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import test_rpt_01_scan_report_service as base  # noqa: E402

PLACEHOLDER_TEXT = ('Apache Tomcat flaw. **Source:** NVD. Users are recommended to upgrade to version '
                    '[FIXED_VERSION], which fixes the issue.')


class FixedVersionPlaceholderTests(base.unittest.TestCase):

    def fill(self, text, mitigation=None):
        from utils.helpers import fill_fixed_version_placeholder
        return fill_fixed_version_placeholder(text, mitigation)

    def test_a_single_known_fix_replaces_the_placeholder(self):
        self.assertEqual(
            self.fill(PLACEHOLDER_TEXT, '11.0.22'),
            'Apache Tomcat flaw. **Source:** NVD. Users are recommended to upgrade to version 11.0.22, which fixes '
            'the issue.')

    def test_a_fix_sentence_lends_its_version(self):
        self.assertIn('upgrade to version 4.1.135.Final, which',
                      self.fill(PLACEHOLDER_TEXT, 'Versions 4.1.135.Final patch the issue'))

    def test_no_known_fix_drops_that_one_sentence(self):
        out = self.fill(PLACEHOLDER_TEXT, None)
        self.assertNotIn('FIXED_VERSION', out)
        self.assertNotIn('recommended to upgrade', out)
        self.assertEqual(out, 'Apache Tomcat flaw. **Source:** NVD.')

    def test_several_fixes_do_not_read_as_one_version(self):
        out = self.fill(PLACEHOLDER_TEXT, '2.18.8, 2.21.4')
        self.assertNotIn('FIXED_VERSION', out)
        self.assertNotIn('2.18.8', out)

    def test_a_text_without_the_placeholder_is_unchanged(self):
        self.assertEqual(self.fill('Plain text. Upgrade soon.', '1.2.3'), 'Plain text. Upgrade soon.')
        self.assertIsNone(self.fill(None, '1.2.3'))
        self.assertEqual(self.fill('', '1.2.3'), '')


class ApprovalStreamsAndMappingTests(base._Base):
    """The world plus a Trivy stream scanned three times, a legacy Trivy stream and dependency findings."""

    def world(self):
        super().world()
        from models.native import NativeTest, NativeTestImport
        s = self.db.session
        self.runs = []
        for day, build in ((dt.date(2026, 10, 1), '1'), (dt.date(2026, 10, 10), '2'), (dt.date(2026, 10, 21), '3')):
            test = NativeTest(environment_id=self.env.id, scan_tool_id=self.trivy.id, title='Trivy Container Scan',
                              service='backend', branch_tag='main', build_id=build, scan_date=day)
            s.add(test)
            s.flush()
            imp = NativeTestImport(test_id=test.id, created=dt.datetime.combine(day, dt.time(6, 0)), status='ok',
                                   scan_metadata={'report_generated_at': f'{day.isoformat()}T06:00:00+00:00'})
            s.add(imp)
            s.flush()
            self.runs.append((test, imp))
        self.latest_test, self.latest_import = self.runs[-1]
        # The older Trivy test of the base world (2026-08-12, no service) is the legacy stream.
        self.dep = self.finding(self.latest_test, 'CVE-2026-41284 in tomcat-embed-core', 'High', cve='CVE-2026-41284',
                                tags=['sca'], cwe='20', component_name='tomcat-embed-core',
                                component_version='11.0.21', description=PLACEHOLDER_TEXT, mitigation='11.0.22')
        self.dep_nofix = self.finding(self.latest_test, 'CVE-2026-41293 in tomcat-embed-core', 'High',
                                      cve='CVE-2026-41293', tags=['sca'], description=PLACEHOLDER_TEXT)
        self.os_pkg = self.finding(self.latest_test, 'CVE-2026-0001 in libssl', 'Medium', cve='CVE-2026-0001',
                                   tags=['os-package'], cwe='79')
        self.code = self.finding(self.latest_test, 'CWE-79 in a template', 'Medium', cwe='79', tags=[])
        for finding in (self.dep, self.dep_nofix, self.os_pkg, self.code):
            self.observe(self.latest_import, finding)
        s.commit()

    # -- data and rendering --------------------------------------------------------------------------------------

    def data(self, **opts):
        from services import scan_report_service as svc
        options = {'min_severity': 'Info', **opts}
        report = svc.enqueue(self.scope(options=options), None, self.user)
        return svc.collect(svc.scope_for_report(report))

    def html(self, data, language='en'):
        from services import scan_report_service as svc
        captured = []

        def fake(source, dest=None, **_kw):
            captured.append(source.getvalue().decode('utf-8'))
            return base._Result()
        with patch('services.scan_report_service.pisa.CreatePDF', side_effect=fake):
            svc.render_pdf(data, language)
        return captured[0]

    # -- 1: approval -----------------------------------------------------------------------------------------------

    def test_the_approval_block_says_it_is_signed_by_hand(self):
        html = self.html(self.data())
        self.assertIn('completed by hand', html)
        self.assertIn('Reviewed by', html)
        self.assertIn('____________________', html)
        text = base.pdf_text(self.pdf(self.data()))
        self.assertIn('completed by hand', text)

    def pdf(self, data, language='en'):
        from services import scan_report_service as svc
        return svc.render_pdf(data, language)

    def test_the_word_file_carries_the_same_note_and_lines(self):
        from services import scan_report_service as svc
        data = self.data()
        blob = svc.render(data, 'en', 'docx')
        import io
        from docx import Document
        text = '\n'.join(p.text for p in Document(io.BytesIO(blob)).paragraphs)
        cells = '\n'.join(c.text for t in Document(io.BytesIO(blob)).tables for r in t.rows for c in r.cells)
        self.assertIn('completed by hand', text)
        self.assertIn('_' * 20, cells)

    # -- 3: streams ------------------------------------------------------------------------------------------------

    def test_a_stream_scanned_three_times_prints_once_with_its_latest_run(self):
        data = self.data()
        keyed = [(s['tool'], s['test_title'], s['service']) for s in data['streams']]
        self.assertEqual(keyed.count(('Trivy Scan', 'Trivy Container Scan', 'backend')), 1)
        stream = next(s for s in data['streams'] if s['service'] == 'backend')
        self.assertEqual(stream['runs'], 3)
        self.assertEqual(stream['first_scan'], '2026-10-01')
        self.assertEqual(stream['import']['id'], self.latest_import.id)
        self.assertFalse(stream['older'])
        self.assertEqual(data['schema'], 6)

    def test_a_stream_that_stopped_while_its_scanner_went_on_is_an_older_stream(self):
        data = self.data()
        legacy = next(s for s in data['streams'] if s['test_title'] == 'Trivy Scan')
        self.assertTrue(legacy['older'])
        self.assertEqual(legacy['newer_scan'], '2026-10-21')
        self.assertEqual(data['streams'][-1]['test_title'], 'Trivy Scan')       # older streams come last
        # The other scanner has no newer stream, so its stream is not marked.
        fortify = next(s for s in data['streams'] if s['tool'] == 'Fortify Scan')
        self.assertFalse(fortify['older'])
        # Its findings stay in the report; only the stream is labelled.
        self.assertTrue({f['id'] for f in data['findings']} >= {self.f_open.id, self.dep.id})

    def test_one_chosen_run_is_never_marked_older(self):
        from services import scan_report_service as svc
        data = svc.collect(self.scope(test_import=self.runs[0][1], options={'min_severity': 'Info'}))
        self.assertEqual(len(data['streams']), 1)
        self.assertFalse(data['streams'][0]['older'])

    def test_the_page_marks_the_older_stream_and_the_runs_covered(self):
        html = self.html(self.data())
        self.assertEqual(html.count('older stream'), 1)
        self.assertIn('not a current scan', html)
        self.assertIn('3 runs, ', html)
        self.assertIn('this section describes the latest', html)

    def test_a_snapshot_of_schema_4_still_renders(self):
        data = self.data()
        for stream in data['streams']:
            for key in ('runs', 'first_scan', 'older', 'newer_scan'):
                stream.pop(key, None)
        data['schema'] = 4
        data['owasp']['sources'].pop('category', None)
        html = self.html(data)
        self.assertNotIn('older stream', html)
        self.assertNotIn('runs, ', html)

    # -- 2: scanner version ----------------------------------------------------------------------------------------

    def test_a_scanner_without_a_version_in_its_report_says_why(self):
        html = self.html(self.data())
        self.assertIn('does not write its version into its report', html)
        # Fortify's version is recorded and printed as it was.
        self.assertIn('26.1.0.0059', html)

    def test_a_recorded_version_is_not_replaced_by_the_reason(self):
        data = self.data()
        for stream in data['streams']:
            if stream['tool'] == 'Trivy Scan':
                stream['scan_metadata'] = {**(stream.get('scan_metadata') or {}), 'tool_version': '0.58.1'}
        html = self.html(data)
        self.assertIn('0.58.1', html)
        self.assertNotIn('does not write its version into its report', html)

    def test_runs_without_metadata_counts_the_printed_streams_only(self):
        from services import scan_report_service as svc
        report = svc.enqueue(self.scope(options={'min_severity': 'Info'}), None, self.user)
        # Printed streams: Fortify (recorded), Trivy backend (recorded), the legacy Trivy stream (none), no others.
        self.assertEqual(svc.runs_without_scan_metadata(report), 1)

    # -- 4: OWASP mapping ------------------------------------------------------------------------------------------

    def test_dependency_findings_are_a03_by_category_not_by_cwe(self):
        from services import scan_report_service as svc
        self.assertEqual(svc.owasp_2025_codes(['sca'], None), (['A03'], 'category'))
        self.assertEqual(svc.owasp_2025_codes(['os-package'], None), (['A03'], 'category'))
        self.assertEqual(svc.owasp_2025_codes(['os-package', 'sca', 'dependency-check'], '20'), (['A03'], 'category'))
        # CWE-79 maps to A05 for code; a dependency carrying it is still a supply-chain finding.
        self.assertEqual(svc.owasp_2025_codes(['sca'], 'CWE-79'), (['A03'], 'category'))
        self.assertEqual(svc.owasp_2025_codes([], 'CWE-79'), (['A05'], 'cwe'))
        self.assertEqual(svc.owasp_2025_codes(['license'], None), ([], None))

    def test_the_report_and_the_standards_page_define_a_dependency_alike(self):
        from models.native import NativeFinding
        from services.findings_service import FindingsService
        tag_sets = [['sca'], ['os-package'], ['os-package', 'sca'], ['license'], [], ['SCA'], ['container', 'sca']]
        rows = [self.finding(self.latest_test, f'tags {i}', 'Low', tags=tags) for i, tags in enumerate(tag_sets)]
        self.db.session.commit()
        by_sql = {r[0] for r in self.db.session.query(NativeFinding.id)
                  .filter(FindingsService._dependency_finding_filter(None)).all()}
        mine = {r.id for r in rows if FindingsService.is_dependency_tags(r.tags)}
        in_scope = {r.id for r in rows}
        self.assertEqual(by_sql & in_scope, mine)

    def test_the_standards_page_and_the_report_name_the_same_category(self):
        from routes import standards
        from services import scan_report_service as svc
        from services.findings_service import FindingsService
        self.assertEqual(standards.DEPENDENCY_CATEGORY, FindingsService.DEPENDENCY_OWASP_CODE)
        self.assertEqual(svc.owasp_2025_codes(['sca'], None)[0], [standards.DEPENDENCY_CATEGORY])

    def test_dependency_findings_leave_not_mapped_and_the_basis_is_listed(self):
        data = self.data()
        by_id = {f['id']: f for f in data['findings']}
        self.assertEqual(by_id[self.dep.id]['owasp_2025'], ['A03'])
        self.assertEqual(by_id[self.dep.id]['owasp_2025_source'], 'category')
        self.assertEqual(by_id[self.os_pkg.id]['owasp_2025'], ['A03'])         # not A05 through its CWE-79
        self.assertEqual(by_id[self.code.id]['owasp_2025'], ['A05'])
        sources = data['owasp']['sources']
        self.assertEqual(sources['category'], 3)
        a03 = next(c for c in data['owasp']['categories'] if c['code'] == 'A03')
        self.assertGreaterEqual(a03['count'], 3)
        html = self.html(data)
        self.assertIn('Software Supply Chain Failures', html)
        self.assertIn('A third-party component (library or operating-system package)', html)

    # -- 5: placeholder --------------------------------------------------------------------------------------------

    def test_the_report_fills_or_drops_the_placeholder_and_the_stored_text_stays(self):
        from models.native import NativeFinding
        data = self.data(detail=True)
        by_id = {f['id']: f for f in data['findings']}

        def text_of(finding):
            segments = by_id[finding.id]['text']['description']
            return ' '.join(seg.get('text') or '' for seg in segments if seg['kind'] == 'p')

        filled = text_of(self.dep)
        self.assertIn('11.0.22', filled)
        self.assertNotIn('FIXED_VERSION', filled)
        dropped = text_of(self.dep_nofix)
        self.assertNotIn('FIXED_VERSION', dropped)
        self.assertNotIn('recommended to upgrade', dropped)
        self.assertIn('Apache Tomcat flaw', dropped)
        self.assertIn('[FIXED_VERSION]', self.db.session.get(NativeFinding, self.dep.id).description)
        self.assertNotIn('FIXED_VERSION', self.html(data))

    # -- the cover's Scanner line ----------------------------------------------------------------------------------

    def test_the_cover_names_each_scanner_once_with_its_known_version(self):
        from services import scan_report_service as svc
        data = self.data()
        view = svc._view(data, 'en')
        # Three runs of one Trivy stream, a legacy Trivy stream and Fortify: two scanners, not five.
        self.assertEqual(view['scanners'], ['Fortify Scan 26.1.0.0059', 'Trivy Scan'])
        html = self.html(data)
        self.assertIn('Fortify Scan 26.1.0.0059, Trivy Scan', html)
        self.assertNotIn('Trivy Scan, Trivy Scan', html)

    def test_a_version_found_on_any_stream_of_the_scanner_is_used_and_nothing_is_blank(self):
        from services import scan_report_service as svc
        streams = [{'tool': 'Trivy Scan', 'meta': {}},
                   {'tool': 'Dependency Check Scan', 'meta': {'tool_version': '12.1.0'}},
                   {'tool': 'Trivy Scan', 'meta': {'tool_version': '0.58.1'}}, {'tool': None, 'meta': {}}]
        self.assertEqual(svc.scanner_summary(streams), ['Trivy Scan 0.58.1', 'Dependency Check Scan 12.1.0'])
        self.assertEqual(svc.scanner_summary([{'tool': 'Trivy Scan', 'meta': {}}] * 30), ['Trivy Scan'])
        self.assertEqual(svc.scanner_summary([]), [])

    def test_the_word_cover_lists_each_scanner_once(self):
        import io
        from docx import Document
        from services import scan_report_service as svc
        doc = Document(io.BytesIO(svc.render(self.data(), 'en', 'docx')))
        everything = '\n'.join([p.text for p in doc.paragraphs] +
                               [c.text for t in doc.tables for r in t.rows for c in r.cells])
        self.assertIn('Fortify Scan 26.1.0.0059, Trivy Scan', everything)
        self.assertNotIn('Trivy Scan, Trivy Scan', everything)
