"""RPT-01 part 2: the scan report's collection service and PDF (`services/scan_report_service.py`).

PostgreSQL (`pg_support`), the real models and the real template. What is checked: which findings a scope holds (a run
against the environment's current state, the states and severity chosen, a project reached through
`NativeEnvironment.product_id` and not through `.engagement`), what a person decided (approver name and role, end date,
justification), threat intel from `NativeVulnIntel`, the Fortify column, the fingerprint (`snapshot_hash`), the request
row (`enqueue`: the row cap, the number, the audit), `verify`, and the PDF itself in English and Turkish (the Turkish
letters are read back with pypdf; the logo, the site name and scanner text are checked in the HTML given to xhtml2pdf).
"""
import copy
import datetime as dt
import io
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support  # noqa: E402


def pdf_text(data):
    from pypdf import PdfReader
    return '\n'.join(page.extract_text() or '' for page in PdfReader(io.BytesIO(data)).pages)


def png_bytes():
    from PIL import Image
    buf = io.BytesIO()
    Image.new('RGB', (120, 40), (15, 118, 110)).save(buf, 'PNG')
    return buf.getvalue()


class _Result:
    err = 0


class _Base(unittest.TestCase):

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        self.db = db
        self.addCleanup(db.session.remove)
        self.app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'en')
        from services.branding_service import BrandingService
        BrandingService.invalidate_cache()
        self.world()

    # -- data ----------------------------------------------------------------------------------------------------

    def finding(self, test, title, severity='High', **kw):
        from models.native import NativeFinding
        row = NativeFinding(test_id=test.id, title=title, severity=severity, active=kw.pop('active', True),
                            date=dt.date(2026, 8, 11), created=dt.datetime(2026, 8, 11, 12, 0), **kw)
        self.db.session.add(row)
        self.db.session.flush()
        return row

    def observe(self, imp, finding, outcome='seen_unchanged'):
        from models.native import NativeFindingObservation
        self.db.session.add(NativeFindingObservation(
            test_import_id=imp.id, finding_id=finding.id, test_id=imp.test_id,
            environment_id=self.env.id, scan_tool_id=imp.test.scan_tool_id, outcome=outcome,
            scan_date=dt.date(2026, 8, 11)))

    def world(self):
        """One Fortify stream with two runs (old, latest), findings in every state, an approved risk acceptance, a
        false positive, threat intel, a second scanner, and a finding in another environment. The environment's
        `project_id` (the old engagement link) is NULL on purpose: only `product_id` is set."""
        from models.dashboard import User
        from models.native import (NativeAppUser, NativeEnvironment, NativeFalsePositive, NativeFalsePositiveFinding,
                                   NativeProduct, NativeProject, NativeRiskAcceptance, NativeRiskAcceptanceFinding,
                                   NativeScanTool, NativeTest, NativeTestImport, NativeVulnIntel)
        s = self.db.session
        portfolio = NativeProduct(name='rpt-portfolio')
        s.add(portfolio)
        s.flush()
        self.project = NativeProject(name='rpt-project', prod_type_id=portfolio.id)
        s.add(self.project)
        s.flush()
        self.env = NativeEnvironment(name='Tag Release', product_id=self.project.id, project_id=None,
                                     source_code_management_uri='https://git.example.com/rpt/project')
        other_env = NativeEnvironment(name='Other', product_id=self.project.id, project_id=None)
        s.add_all([self.env, other_env])
        s.flush()
        self.fortify = NativeScanTool(name='Fortify Scan', category='sast')
        self.trivy = NativeScanTool(name='Trivy Scan', category='sca')
        s.add_all([self.fortify, self.trivy])
        s.flush()
        self.test = NativeTest(environment_id=self.env.id, scan_tool_id=self.fortify.id, title='Fortify Scan',
                               branch_tag='release/2.4', commit_hash='a' * 40, build_id='77',
                               scan_date=dt.date(2026, 8, 11))
        trivy_test = NativeTest(environment_id=self.env.id, scan_tool_id=self.trivy.id, title='Trivy Scan',
                                scan_date=dt.date(2026, 8, 12))
        other_test = NativeTest(environment_id=other_env.id, scan_tool_id=self.fortify.id, title='Fortify Scan')
        s.add_all([self.test, trivy_test, other_test])
        s.flush()
        meta = {'tool_version': '26.1.0.0059', 'ruleset_version': '2026.1.0.0006', 'loc': 53002, 'files_scanned': 543,
                'scan_duration_s': 237, 'scan_policy': 'security', 'filtered_categories': ['Dead Code: Unused Method'],
                'rulepacks': [{'name': 'Core, Java', 'version': '2026.1.0.0006'}],
                'machine': {'hostname': 'build-host-7', 'platform': 'Linux', 'username': 'jenkins'},
                'command_line': ['-scan', '-b', 'rpt-build'], 'warnings': ['Could not resolve a reference']}
        self.old_import = NativeTestImport(test_id=self.test.id, created=dt.datetime(2026, 8, 1, 9, 0), status='ok',
                                           scan_metadata=None)
        self.new_import = NativeTestImport(test_id=self.test.id, created=dt.datetime(2026, 8, 11, 12, 3), status='ok',
                                           findings_parsed=6, initiator_type='user', initiator_name='Ayşe Yılmaz',
                                           scan_metadata=meta, artifact_hash='b' * 64)
        trivy_import = NativeTestImport(test_id=trivy_test.id, created=dt.datetime(2026, 8, 12, 9, 0), status='ok')
        s.add_all([self.old_import, self.new_import, trivy_import])
        s.flush()

        # CVE columns are what the scanner said; the live intel table is what the report must use.
        s.add_all([NativeVulnIntel(cve='CVE-2024-1111', epss_score=0.5, kev_listed=True),
                   NativeVulnIntel(cve='CVE-2024-2222', epss_score=0.01, kev_listed=False)])
        self.f_open = self.finding(self.test, 'CWE-89: SQL Injection (src/A.java:1)', 'Critical', file_path='src/A.java',
                                   line=1, cwe='89', cve='CVE-2024-1111', kev_listed=False,
                                   description='<script>alert(1)</script><p>Tainted <b>input</b> reaches a query.</p>',
                                   mitigation='Use parameters.', refs='https://cwe.mitre.org/data/definitions/89.html javascript:alert(1)',
                                   tags=['OWASP-A05:2025', 'CWE-Top25'], unique_id_from_tool='C' * 32,
                                   scanner_evidence={'fortify': {'source': 'priority_order', 'priority': 'Critical',
                                                                 'impact': 5.0, 'likelihood': 3.0}})
        self.f_stale_kev = self.finding(self.test, 'CWE-79: Cross-Site Scripting', 'Medium', file_path='src/B.java',
                                        line=2, cve='CVE-2024-2222', kev_listed=True)
        self.f_fixed = self.finding(self.test, 'CWE-327: Weak Encryption', 'High', file_path='src/C.java', line=3,
                                    active=False, mitigated=dt.datetime(2026, 8, 11, 12, 3))
        self.f_ra = self.finding(self.test, 'CWE-259: Hardcoded Password', 'High', file_path='src/D.java', line=4,
                                 active=False, risk_accepted=True)
        self.f_fp = self.finding(self.test, 'CWE-566: Access Control', 'Low', file_path='src/E.java', line=5,
                                 active=False, false_p=True)
        self.f_dup = self.finding(self.test, 'Duplicate', 'High', duplicate=True)
        self.f_review = self.finding(self.test, 'Under review', 'High', under_review=True)
        self.f_only_old = self.finding(self.test, 'CWE-1: Seen only by the old run', 'Medium', file_path='src/F.java',
                                       line=6)
        self.f_trivy = self.finding(trivy_test, 'CVE-2024-3333 in libfoo', 'High', component_name='libfoo',
                                    component_version='1.2', cve='CVE-2024-3333')
        self.f_elsewhere = self.finding(other_test, 'Another environment', 'Critical')
        for f in (self.f_open, self.f_stale_kev, self.f_ra, self.f_fp, self.f_dup, self.f_review):
            self.observe(self.new_import, f)
        self.observe(self.new_import, self.f_fixed, 'closed')
        for f in (self.f_open, self.f_only_old, self.f_fixed):
            self.observe(self.old_import, f)
        self.observe(trivy_import, self.f_trivy, 'new')

        approver = NativeAppUser(username='mehmet', first_name='Mehmet', last_name='Öztürk', email='mehmet@example.com')
        s.add(approver)
        for uid, name, email, role in (('u-req', 'Zeynep Kaya', 'zeynep@example.com', 'sec_admin'),
                                       ('u-app', 'Mehmet Öztürk', 'mehmet@example.com', 'po')):
            user = User(id=uid, name=name, email=email)
            user.role = role
            s.add(user)
        s.flush()
        ra = NativeRiskAcceptance(name='RA-1', status='approved', approved_by_id=approver.id, origin='human',
                                  approved_at=dt.datetime(2026, 9, 2, 10, 0), expiration_date=dt.date(2027, 3, 1))
        fp = NativeFalsePositive(name='FP-1', justification='The value is a compile-time constant.\n\nChecked ğüşıöçİ.',
                                 created_at=dt.datetime(2026, 9, 5, 9, 0))
        s.add_all([ra, fp])
        s.flush()
        s.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=self.f_ra.id))
        s.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=self.f_fp.id))
        s.commit()
        self.user = s.get(User, 'u-req')

    def scope(self, **kw):
        from services import scan_report_service as svc
        options = kw.pop('options', {})
        return svc.resolve_scope(self.env, options=options, **kw)

    def titles(self, data):
        return {f['title'] for f in data['findings']}


class ScopeTestCase(_Base):

    def test_the_latest_run_holds_what_that_run_saw_and_closed(self):
        from services import scan_report_service as svc
        data = svc.collect(self.scope(scan_tool=self.fortify, options={'min_severity': 'Info'}))
        ids = {f['id'] for f in data['findings']}
        # Seen by the latest run (open, risk accepted, false positive, a KEV one) and closed by it (fixed). Not the
        # duplicate, not the finding under review, not the one only the old run saw, nothing from other scanners.
        self.assertEqual(ids, {self.f_open.id, self.f_stale_kev.id, self.f_fixed.id, self.f_ra.id, self.f_fp.id})
        self.assertEqual({f['state'] for f in data['findings']},
                         {'open', 'fixed', 'risk_accepted', 'false_positive'})
        self.assertEqual(data['scope']['mode'], 'latest')
        self.assertEqual(data['counts']['total'], 5)
        self.assertEqual(data['counts']['by_state']['open'], 2)

    def test_one_chosen_run_is_that_run_only(self):
        from services import scan_report_service as svc
        data = svc.collect(self.scope(test_import=self.old_import, options={'states': ['open']}))
        self.assertEqual({f['id'] for f in data['findings']}, {self.f_open.id, self.f_only_old.id})
        self.assertEqual(data['scope']['mode'], 'import')
        self.assertEqual([s['import']['id'] for s in data['streams']], [self.old_import.id])

    def test_the_current_state_is_the_environments_findings_and_nothing_else(self):
        from services import scan_report_service as svc
        data = svc.collect(self.scope(options={'run': 'current', 'min_severity': 'Info'}))
        self.assertIn(self.f_only_old.id, {f['id'] for f in data['findings']})      # not seen by the latest run
        self.assertIn(self.f_trivy.id, {f['id'] for f in data['findings']})         # another scanner of this environment
        self.assertNotIn(self.f_elsewhere.id, {f['id'] for f in data['findings']})  # another environment
        self.assertNotIn(self.f_dup.id, {f['id'] for f in data['findings']})
        self.assertNotIn(self.f_review.id, {f['id'] for f in data['findings']})
        narrowed = svc.collect(self.scope(scan_tool=self.trivy, options={'run': 'current'}))
        self.assertEqual({f['id'] for f in narrowed['findings']}, {self.f_trivy.id})

    def test_states_and_minimum_severity_narrow_the_set(self):
        from services import scan_report_service as svc
        only_open = svc.collect(self.scope(scan_tool=self.fortify, options={'states': ['open'], 'min_severity': 'Info'}))
        self.assertEqual({f['id'] for f in only_open['findings']}, {self.f_open.id, self.f_stale_kev.id})
        high = svc.collect(self.scope(scan_tool=self.fortify, options={'min_severity': 'High'}))
        self.assertEqual({f['severity'] for f in high['findings']}, {'Critical', 'High'})
        self.assertNotIn(self.f_fp.id, {f['id'] for f in high['findings']})       # Low, below the default floor too

    def test_open_means_the_robust_active_rule(self):
        from models.native import NativeFinding
        from services.findings_service import FindingsService
        from services import scan_report_service as svc
        data = svc.collect(self.scope(scan_tool=self.fortify, options={'run': 'current', 'states': ['open'],
                                                                       'min_severity': 'Info'}))
        robust = {r[0] for r in self.db.session.query(NativeFinding.id).filter(
            NativeFinding.test_id == self.test.id, FindingsService._robust_active_filter(),
            NativeFinding.under_review == False)}                                   # noqa: E712
        self.assertEqual({f['id'] for f in data['findings']}, robust)
        self.assertEqual(robust, {self.f_open.id, self.f_stale_kev.id, self.f_only_old.id})

    def test_the_project_is_the_environments_product_not_its_engagement(self):
        from services import scan_report_service as svc
        self.assertIsNone(self.env.project_id)
        scope = self.scope()
        self.assertEqual(scope.project.id, self.project.id)
        self.assertEqual(svc.collect(scope)['scope']['project'], 'rpt-project')
        self.assertEqual(svc.collect(scope)['scope']['product'], 'rpt-portfolio')
        self.env.product_id = None
        self.db.session.commit()
        with self.assertRaises(svc.ScanReportError):
            self.scope()

    def test_an_empty_choice_is_not_the_default(self):
        from services import scan_report_service as svc
        self.assertEqual(svc.normalize_options(None)['states'], list(svc.DEFAULT_STATES))
        with self.assertRaises(svc.ScanReportError):
            svc.normalize_options({'states': []})
        with self.assertRaises(svc.ScanReportError):
            svc.normalize_options({'states': ['open', 'bogus']})
        with self.assertRaises(svc.ScanReportError):
            svc.normalize_options({'min_severity': 'Urgent'})

    def test_pieces_that_do_not_belong_together_are_refused(self):
        from models.native import NativeEnvironment, NativeScanTool
        from services import scan_report_service as svc
        loner = NativeScanTool(name='Semgrep')
        self.db.session.add(loner)
        self.db.session.flush()
        with self.assertRaises(svc.ScanReportError):
            self.scope(scan_tool=loner)
        elsewhere = NativeEnvironment(name='Third', product_id=self.project.id)
        self.db.session.add(elsewhere)
        self.db.session.flush()
        with self.assertRaises(svc.ScanReportError):
            svc.resolve_scope(elsewhere, test_import=self.new_import)
        with self.assertRaises(svc.NoScanRun):
            svc.collect(svc.resolve_scope(elsewhere))

    def test_every_error_a_caller_must_not_retry_is_localized(self):
        from utils.errors import LocalizedError
        from services import scan_report_service as svc
        for cls in (svc.ScanReportError, svc.ScopeTooLarge, svc.NoScanRun):
            self.assertTrue(issubclass(cls, LocalizedError))
        self.assertFalse(issubclass(svc.PdfRenderError, LocalizedError))
        self.assertFalse(hasattr(svc, 'SCAN_REPORT_MAX_PDF_BYTES'))


class ContentTestCase(_Base):

    def collect(self, **opts):
        from services import scan_report_service as svc
        options = {'min_severity': 'Info', **opts}
        return svc.collect(self.scope(scan_tool=self.fortify, options=options))

    def by_id(self, data):
        return {f['id']: f for f in data['findings']}

    def test_what_people_decided_is_in_the_data(self):
        rows = self.by_id(self.collect())
        ra = rows[self.f_ra.id]['risk_acceptance']
        self.assertEqual(ra['approved_by'], 'Mehmet Öztürk')
        self.assertEqual(ra['approver_role'], 'po')
        self.assertEqual(ra['approved_at'], '2026-09-02')
        self.assertEqual(ra['expires'], '2027-03-01')
        self.assertIn('compile-time constant', rows[self.f_fp.id]['false_positive']['justification'][0])
        self.assertIsNone(rows[self.f_open.id]['risk_acceptance'])
        self.assertEqual(rows[self.f_fixed.id]['closed_on'], '2026-08-11')

    def test_threat_intel_comes_from_the_intel_table_not_the_finding(self):
        rows = self.by_id(self.collect())
        self.assertTrue(rows[self.f_open.id]['kev'])                  # column False, table True
        self.assertEqual(rows[self.f_open.id]['epss'], 0.5)
        self.assertFalse(rows[self.f_stale_kev.id]['kev'])            # column True, table False
        self.assertEqual(self.collect()['counts']['kev_open'], 1)

    def test_fortify_findings_carry_the_priority_folder_and_a_cwe_label(self):
        data = self.collect()
        row = self.by_id(data)[self.f_open.id]
        self.assertEqual(row['fortify']['folder'], 'Critical')
        self.assertEqual(row['cwe'], 'CWE-89')
        self.assertEqual(row['category'], 'CWE-89: SQL Injection')
        self.assertEqual(row['scanner_id'], 'C' * 32)
        self.assertEqual(data['counts']['fortify_folders']['Critical'], 1)
        self.assertEqual(row['owasp_2025'], ['A05'])
        self.assertEqual(data['standards']['cwe_top25'], 1)
        self.assertNotIn('owasp', data['standards'])                   # the OWASP breakdown is its own section

    def test_scanner_text_is_plain_and_links_are_http_only(self):
        row = self.by_id(self.collect())[self.f_open.id]['text']
        self.assertEqual({seg['kind'] for seg in row['description']}, {'p'})
        flat = ' '.join(seg['text'] for seg in row['description'])
        self.assertNotIn('<', flat)
        self.assertIn('Tainted input reaches a query.', flat)
        self.assertEqual(row['references'], ['https://cwe.mitre.org/data/definitions/89.html'])

    def test_the_scan_host_is_in_the_data_the_user_name_and_command_line_are_not(self):
        plain = self.collect()
        meta = plain['streams'][0]['scan_metadata']
        self.assertEqual(meta['scan_host'], {'hostname': 'build-host-7', 'platform': 'Linux'})   # K7: the host
        self.assertNotIn('machine', meta)
        self.assertEqual(meta['scan_host'], {'hostname': 'build-host-7', 'platform': 'Linux'})
        self.assertNotIn('command_line', meta)
        self.assertNotIn('jenkins', repr(plain))                                                 # K7: never the user
        asked = self.collect(appendix_b=True)
        self.assertEqual(asked['streams'][0]['scan_metadata']['command_line'], ['-scan', '-b', 'rpt-build'])
        self.assertNotIn('machine', asked['streams'][0]['scan_metadata'])
        self.assertNotIn('jenkins', repr(asked))
        self.assertEqual(asked['streams'][0]['scan_metadata']['scan_host']['hostname'], 'build-host-7')

    def test_a_run_without_a_host_has_no_host_key(self):
        self.new_import.scan_metadata = {'tool_version': '1', 'machine': {'username': 'jenkins'}}
        self.db.session.commit()
        meta = self.collect()['streams'][0]['scan_metadata']
        self.assertNotIn('scan_host', meta)
        self.assertNotIn('jenkins', repr(meta))

    def test_a_user_name_stored_beside_the_host_never_reaches_the_data(self):
        """K7 still holds: only hostname and platform are taken from `machine`, whatever else a parser stored."""
        from services import scan_report_service as svc
        host = svc._scan_metadata({'machine': {'hostname': 'build-host-7', 'platform': 'Linux',
                                               'username': 'svc-scanner', 'user': 'root'}}, True)['scan_host']
        self.assertEqual(host, {'hostname': 'build-host-7', 'platform': 'Linux'})
        self.assertIsNone(svc._scan_host({'username': 'svc-scanner'}))
        self.assertIsNone(svc._scan_host(None))
        self.assertIsNone(svc._scan_host({'hostname': '  ', 'platform': None}))

    def test_method_facts_come_from_the_run(self):
        stream = self.collect()['streams'][0]
        self.assertEqual(stream['tool'], 'Fortify Scan')
        self.assertEqual(stream['scan_metadata']['tool_version'], '26.1.0.0059')
        self.assertEqual(stream['import']['importer']['name'], 'Ayşe Yılmaz')
        self.assertEqual(stream['import']['artifact_sha256'], 'b' * 64)
        self.assertEqual(stream['commit_hash'], 'a' * 40)
        self.assertEqual(stream['scan_date'], '2026-08-11')

    def test_the_detail_section_stops_at_its_cap_and_says_so(self):
        from services import scan_report_service as svc
        with patch.object(svc, 'SCAN_REPORT_MAX_DETAILED', 2):
            data = self.collect()
        self.assertEqual(data['detailed'], {'shown': 2, 'total': 5})
        self.assertEqual(sum(1 for f in data['findings'] if 'text' in f), 2)
        self.assertEqual([f['severity'] for f in data['findings']][:2], ['Critical', 'High'])   # most severe first
        self.assertIsNone(self.collect(detail=False)['detailed'])

    def test_too_many_rows_are_refused(self):
        from services import scan_report_service as svc
        with patch.object(svc, 'SCAN_REPORT_MAX_ROWS', 3):
            with self.assertRaises(svc.ScopeTooLarge) as caught:
                self.collect()
        self.assertIn('limit is 3', str(caught.exception))


class SnapshotTestCase(_Base):

    def test_the_same_data_gives_the_same_hash_in_any_order(self):
        from services import scan_report_service as svc
        data = svc.collect(self.scope(scan_tool=self.fortify))
        shuffled = copy.deepcopy(data)
        shuffled['findings'].reverse()
        shuffled['document']['generated_at'] = '2030-01-01T00:00:00'
        shuffled['document']['report_no'] = 'SR-2030-000009'
        self.assertEqual(svc.snapshot_hash(data), svc.snapshot_hash(shuffled))
        self.assertRegex(svc.snapshot_hash(data), r'^[0-9a-f]{64}$')
        self.assertEqual(svc.snapshot_hash(data), svc.snapshot_hash(svc.collect(self.scope(scan_tool=self.fortify))))

    def test_a_changed_finding_or_scope_changes_the_hash(self):
        from services import scan_report_service as svc
        data = svc.collect(self.scope(scan_tool=self.fortify))
        changed = copy.deepcopy(data)
        changed['findings'][0]['severity'] = 'Low'
        self.assertNotEqual(svc.snapshot_hash(data), svc.snapshot_hash(changed))
        other = svc.collect(self.scope(scan_tool=self.fortify, options={'states': ['open']}))
        self.assertNotEqual(svc.snapshot_hash(data), svc.snapshot_hash(other))


class EnqueueTestCase(_Base):

    def test_a_request_is_a_queued_row_without_a_pdf(self):
        from models.dashboard import AuditLog
        from models.native import NativeScanReport
        from services import scan_report_service as svc
        report = svc.enqueue(self.scope(scan_tool=self.fortify, options={'language': 'tr', 'classification': 'Çok gizli'}),
                             None, self.user)
        row = self.db.session.get(NativeScanReport, report.id)
        self.assertEqual(row.status, 'queued')
        self.assertIsNone(row.pdf_data)
        self.assertEqual(row.requested_by_id, 'u-req')
        self.assertEqual((row.language, row.classification, row.revision), ('tr', 'Çok gizli', 1))
        self.assertRegex(row.report_no, r'^SR-\d{4}-\d{6}$')
        self.assertEqual((row.environment_id, row.project_id, row.scan_tool_id),
                         (self.env.id, self.project.id, self.fortify.id))
        again = svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user)
        self.assertEqual(again.revision, 2)
        self.assertNotEqual(again.report_no, row.report_no)
        audit = AuditLog.query.filter_by(action='scan_report_requested').order_by(AuditLog.id).all()
        self.assertEqual(len(audit), 2)
        self.assertIn(row.report_no, audit[0].detail)
        self.assertEqual(audit[0].actor_type, 'human')

    def test_a_scope_over_the_row_cap_is_refused_at_once(self):
        from models.native import NativeScanReport
        from services import scan_report_service as svc
        with patch.object(svc, 'SCAN_REPORT_MAX_ROWS', 2):
            with self.assertRaises(svc.ScopeTooLarge):
                svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user)
        self.assertEqual(NativeScanReport.query.count(), 0)

    def test_no_run_and_no_user_are_refused(self):
        from models.native import NativeEnvironment
        from services import scan_report_service as svc
        bare = NativeEnvironment(name='Bare', product_id=self.project.id)
        self.db.session.add(bare)
        self.db.session.flush()
        with self.assertRaises(svc.NoScanRun):
            svc.enqueue(svc.resolve_scope(bare), None, self.user)
        with self.assertRaises(svc.ScanReportError):
            svc.enqueue(self.scope(), None, None)

    def test_a_stored_row_gives_back_its_scope(self):
        from services import scan_report_service as svc
        report = svc.enqueue(self.scope(scan_tool=self.fortify, options={'states': ['open'], 'detail': False}),
                             None, self.user)
        scope = svc.scope_for_report(report)
        self.assertEqual(scope.scan_tool.id, self.fortify.id)
        self.assertEqual(scope.options['states'], ['open'])
        data = svc.collect(scope)
        self.assertEqual(data['document']['report_no'], report.report_no)
        self.assertEqual(data['document']['requested_by'], {'name': 'Zeynep Kaya', 'role': 'sec_admin'})


class VerifyTestCase(_Base):

    def test_the_stored_file_hash_is_what_matches(self):
        from services import scan_report_service as svc
        report = svc.enqueue(self.scope(scan_tool=self.fortify), None, self.user)
        digest = svc.sha256_hex(b'%PDF-1.4 a file')
        self.assertEqual(svc.verify(report.report_no, digest)['result'], svc.VERIFY_NOT_READY)
        report.status, report.pdf_sha256 = 'ready', digest
        self.db.session.commit()
        found = svc.verify(report.report_no.lower(), digest.upper())
        self.assertEqual((found['result'], found['report'].id), (svc.VERIFY_MATCH, report.id))
        self.assertEqual(svc.verify(report.report_no, svc.sha256_hex(b'edited'))['result'], svc.VERIFY_MISMATCH)
        self.assertEqual(svc.verify('SR-1999-000001', digest)['result'], svc.VERIFY_UNKNOWN)
        self.assertEqual(svc.verify(report.report_no, 'not a hash')['result'], svc.VERIFY_INVALID)


class RenderTestCase(_Base):

    def data(self, **opts):
        from services import scan_report_service as svc
        report = svc.enqueue(self.scope(scan_tool=self.fortify, options={'prepared_for': 'Ağrı Güvenlik İşleri', **opts}),
                            None, self.user)
        data = svc.collect(svc.scope_for_report(report))
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        return data

    def capture(self):
        html = []

        def fake(source, dest=None, **_kw):
            html.append(source.getvalue().decode('utf-8'))
            return _Result()
        patcher = patch('services.scan_report_service.pisa.CreatePDF', side_effect=fake)
        patcher.start()
        self.addCleanup(patcher.stop)
        return html

    def test_a_turkish_report_reads_in_turkish_and_draws_the_letters(self):
        from services import scan_report_service as svc
        data = self.data()
        data['findings'][0]['title'] = 'Şifre yönetimi ğüşıöçİ'
        data['findings'][0]['category'] = None
        text = pdf_text(svc.render_pdf(data, 'tr'))
        self.assertIn('Belge kontrolü', text)
        self.assertIn('Yönetici özeti', text)
        self.assertIn('Şifre yönetimi ğüşıöçİ', text)
        self.assertIn('Ağrı Güvenlik İşleri', text)
        self.assertIn('7 Eki 2026', text)                      # month name in Turkish
        self.assertIn('Mehmet Öztürk', text)                   # the approver, printed with the decision
        self.assertIn('Gizli', text)                           # the default label, translated
        self.assertIn('Giderildi', text)                       # the finding state vocabulary
        for word in ('İçindekiler', 'Genel risk seviyesi', 'Öncelikli öneriler', 'Tarama makinesi', 'Onay',
                     'OWASP Top 10 2025', 'Ek A — Standartlar', 'Önerilen düzeltme'):
            self.assertIn(word, text)
        self.assertNotIn('Document control', text)
        self.assertNotIn('2021', text)

    def test_an_english_report_reads_in_english(self):
        from services import scan_report_service as svc
        text = pdf_text(svc.render_pdf(self.data(), 'en'))
        self.assertIn('Document control', text)
        self.assertIn('Executive Summary', text)
        self.assertIn('Oct 7, 2026', text)
        self.assertIn('Confidential', text)
        self.assertIn('26.1.0.0059', text)                     # the scanner's own version, from scan_metadata
        self.assertIn('Not recorded', text)                    # a field the run never said
        self.assertIn('Approved by Mehmet', text)
        self.assertIn('compile-time constant', text)
        self.assertIn('Scan host', text)
        self.assertIn('build-host-7 (Linux)', text)            # K7: the host is printed, the user never
        self.assertNotIn('jenkins', text)
        self.assertNotIn('rpt-build', text)                    # the command line only in the opt-in appendix
        for section in ('Contents', 'Document control', 'Approval', 'Overall risk level', 'Priority recommendations',
                        'OWASP Top 10 2025', 'Appendix A — Standards', 'Definitions'):
            self.assertIn(section, text)

    def test_one_template_serves_both_languages_in_one_process(self):
        from services import scan_report_service as svc
        data = self.data()
        first = pdf_text(svc.render_pdf(data, 'tr'))
        second = pdf_text(svc.render_pdf(data, 'en'))
        third = pdf_text(svc.render_pdf(data, 'tr'))
        self.assertIn('Açık', first)
        self.assertNotIn('Açık', second)
        self.assertIn('Açık', third)

    def test_the_appendix_with_the_command_line_is_opt_in(self):
        from services import scan_report_service as svc
        text = pdf_text(svc.render_pdf(self.data(appendix_b=True), 'en'))
        self.assertIn('Command Line and Warnings', text)
        self.assertIn('-scan -b rpt-build', text)
        self.assertIn('Could not resolve a reference', text)
        self.assertNotIn('jenkins', text)

    def test_the_scan_host_row_says_not_recorded_when_the_run_has_none_and_never_prints_a_user_name(self):
        """K7 (updated by the user 2026-10-07): the host is printed, "Not recorded" without one, no user name ever."""
        import re
        from models import db
        from services import scan_report_service as svc
        html = self.capture()
        svc.render_pdf(self.data(), 'en')
        self.assertRegex(html[-1], r'Scan host</td><td>build-host-7 \(Linux\)</td>')
        data = self.data()
        data['streams'][0]['scan_metadata'].pop('scan_host')
        svc.render_pdf(data, 'en')
        self.assertRegex(html[-1], r'Scan host</td><td><font[^>]*><i>Not recorded</i></font></td>')
        # A parser that stored a user name beside the host: it never gets as far as the data or the document.
        stored = dict(self.new_import.scan_metadata)
        stored['machine'] = {'hostname': 'build-host-7', 'platform': 'Linux', 'username': 'svc-scanner'}
        self.new_import.scan_metadata = stored
        db.session.flush()
        data = self.data(appendix_b=True)
        svc.render_pdf(data, 'en')
        self.assertNotIn('svc-scanner', repr(data))
        self.assertNotIn('svc-scanner', html[-1])

    def test_scanner_text_never_reaches_the_pdf_as_markup(self):
        from services import scan_report_service as svc
        html = self.capture()
        data = self.data()
        data['findings'][0]['title'] = '<img src=x onerror=alert(1)> Title'
        svc.render_pdf(data, 'en')
        self.assertNotIn('<img src=x', html[-1])
        self.assertNotIn('<script', html[-1])

    def test_the_detail_cap_is_said_in_the_document(self):
        from services import scan_report_service as svc
        html = self.capture()
        with patch.object(svc, 'SCAN_REPORT_MAX_DETAILED', 2):
            data = self.data()
        svc.render_pdf(data, 'en')
        self.assertIn('Details are given for the 2 most severe of 5 findings', html[-1])

    def test_a_failed_draw_is_an_error_not_none(self):
        from services import scan_report_service as svc
        data = self.data()

        class Failed:
            err = 1
        with patch('services.scan_report_service.pisa.CreatePDF', return_value=Failed()):
            with self.assertRaises(svc.PdfRenderError):
                svc.render_pdf(data, 'en')

    def test_a_report_with_no_findings_is_still_a_document(self):
        from services import scan_report_service as svc
        data = self.data(states=['out_of_scope'])
        self.assertEqual(data['counts']['total'], 0)
        text = pdf_text(svc.render_pdf(data, 'en'))
        self.assertIn('No findings match', text)
        self.assertIn('There are no open findings', text)


class OwaspTestCase(_Base):
    """Part 6: the OWASP Top 10 2025 section. Only the 2025 edition is ever named; a finding's category comes from
    its 2025 tag, else its 2021 tag translated, else its CWE; the rest are "not mapped"."""

    def setUp(self):
        super().setUp()
        self.f_ra.tags = ['OWASP-A02:2021']                     # 2021 only: Cryptographic Failures is A04 in 2025
        self.f_fp.cwe = '566'                                   # CWE only: CWE-566 maps to A01 in 2025
        self.f_stale_kev.tags = ['OWASP-API1:2023']             # an API project's tag, no 2025 category
        self.db.session.commit()

    def collect(self, **opts):
        from services import scan_report_service as svc
        return svc.collect(self.scope(scan_tool=self.fortify, options={'min_severity': 'Info', **opts}))

    def test_the_category_and_its_source_per_finding(self):
        from services import scan_report_service as svc
        self.assertEqual(svc.owasp_2025_codes(['OWASP-A05:2025', 'OWASP-A03:2021', 'CWE-Top25'], '89'), (['A05'], 'tag'))
        self.assertEqual(svc.owasp_2025_codes(['OWASP-A03:2021'], None), (['A05'], 'edition'))
        self.assertEqual(svc.owasp_2025_codes(['OWASP-A10:2021'], None), (['A01'], 'edition'))     # SSRF folded into A01
        self.assertEqual(svc.owasp_2025_codes([], 'CWE-79'), (['A05'], 'cwe'))
        self.assertEqual(svc.owasp_2025_codes([], '79'), (['A05'], 'cwe'))
        self.assertEqual(svc.owasp_2025_codes(['OWASP-A99:2025', 'OWASP-A01:2017'], None), ([], None))
        self.assertEqual(svc.owasp_2025_codes(None, None), ([], None))

    def test_the_section_counts_every_finding_once_and_names_no_other_edition(self):
        data = self.collect()
        rows = {f['id']: f for f in data['findings']}
        self.assertEqual((rows[self.f_open.id]['owasp_2025'], rows[self.f_open.id]['owasp_2025_source']), (['A05'], 'tag'))
        self.assertEqual((rows[self.f_ra.id]['owasp_2025'], rows[self.f_ra.id]['owasp_2025_source']), (['A04'], 'edition'))
        self.assertEqual((rows[self.f_fp.id]['owasp_2025'], rows[self.f_fp.id]['owasp_2025_source']), (['A01'], 'cwe'))
        self.assertEqual((rows[self.f_fixed.id]['owasp_2025'], rows[self.f_fixed.id]['owasp_2025_source']), ([], None))
        self.assertEqual(rows[self.f_stale_kev.id]['owasp_api'], ['API1'])
        section = data['owasp']
        self.assertEqual(section['sources'], {'category': 0, 'tag': 1, 'edition': 1, 'cwe': 1, 'unmapped': 2})
        by_code = {c['code']: c for c in section['categories']}
        self.assertEqual([c['code'] for c in section['categories']],
                         ['A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07', 'A08', 'A09', 'A10', 'unmapped'])
        self.assertEqual((by_code['A05']['count'], by_code['A05']['open_count'], by_code['A05']['open']['Critical']), (1, 1, 1))
        self.assertEqual((by_code['A04']['count'], by_code['A04']['open_count']), (1, 0))
        self.assertEqual(by_code['A05']['top'], [self.f_open.id])
        self.assertEqual(by_code['unmapped']['count'], 2)
        self.assertEqual(sum(c['count'] for c in section['categories']), data['counts']['total'])
        self.assertEqual(section['api'], [{'code': 'API1', 'open_count': 1, 'count': 1}])
        self.assertNotIn('2021', repr(section))
        self.assertEqual(data['schema'], 6)

    def test_the_document_names_only_the_2025_edition(self):
        from services import scan_report_service as svc
        data = self.collect()
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        for language, words in (('en', ('OWASP Top 10 2025', 'A04 — Cryptographic Failures', 'Not mapped to a category',
                                        'OWASP API Security Top 10 2023', 'A04 Cryptographic Failures')),
                                ('tr', ('OWASP Top 10 2025', 'A04 — Cryptographic Failures'))):
            with self.subTest(language=language):
                text = pdf_text(svc.render_pdf(data, language))
                for word in words:
                    self.assertIn(word, text)
                self.assertNotIn('2021', text)
                self.assertNotIn('OWASP-A', text)              # codes are printed as "A04", never as raw tags

    def test_grouping_by_category_is_an_option_in_the_snapshot(self):
        from services import scan_report_service as svc
        self.assertEqual(svc.normalize_options({})['group_by'], 'severity')
        self.assertEqual(svc.normalize_options({'group_by': 'owasp2025'})['group_by'], 'owasp2025')
        with self.assertRaises(svc.ScanReportError):
            svc.normalize_options({'group_by': 'colour'})
        by_severity = self.collect()
        by_category = self.collect(group_by='owasp2025')
        self.assertEqual(by_severity['options']['group_by'], 'severity')
        self.assertEqual(by_category['options']['group_by'], 'owasp2025')
        self.assertNotEqual(svc.snapshot_hash(by_severity), svc.snapshot_hash(by_category))
        self.assertEqual([f['id'] for f in by_severity['findings']], [f['id'] for f in by_category['findings']])
        html = []

        def fake(source, dest=None, **_kw):
            html.append(source.getvalue().decode('utf-8'))
            return _Result()
        with patch('services.scan_report_service.pisa.CreatePDF', side_effect=fake):
            svc.render_pdf(by_category, 'en')
            svc.render_pdf(by_severity, 'en')
        grouped, flat = html
        self.assertIn('A01 — Broken Access Control (1)', grouped)
        self.assertIn('Not mapped to a category (2)', grouped)
        self.assertNotIn('A01 — Broken Access Control (1)', flat)
        self.assertIn('Ordered by severity', flat)


class SummaryTestCase(_Base):
    """Part 6: the overall risk level and the priority recommendations are derived from the counts, never written."""

    def counts(self, open_by=None, kev_open=0, closed_by=None):
        from services import scan_report_service as svc
        matrix = {sev: {st: 0 for st in svc.STATES} for sev in svc.SEVERITIES}
        for sev, n in (open_by or {}).items():
            matrix[sev]['open'] = n
        for sev, n in (closed_by or {}).items():
            matrix[sev]['fixed'] = n
        return {'matrix': matrix, 'kev_open': kev_open}

    def test_the_risk_level_rule(self):
        from services import scan_report_service as svc
        self.assertEqual(svc.overall_risk_level(self.counts({'Critical': 1, 'Low': 9})), 'critical')
        self.assertEqual(svc.overall_risk_level(self.counts({'High': 1})), 'high')
        self.assertEqual(svc.overall_risk_level(self.counts({'Medium': 2}, kev_open=1)), 'high')   # KEV lifts to High
        self.assertEqual(svc.overall_risk_level(self.counts({'Medium': 2})), 'medium')
        self.assertEqual(svc.overall_risk_level(self.counts({'Low': 1})), 'low')
        self.assertEqual(svc.overall_risk_level(self.counts({'Info': 1})), 'low')
        self.assertEqual(svc.overall_risk_level(self.counts({}, closed_by={'Critical': 5})), 'none')  # closed is not risk

    def test_the_recommendations_come_from_the_data(self):
        from services import scan_report_service as svc
        data = svc.collect(self.scope(scan_tool=self.fortify, options={'min_severity': 'Info'}))
        items = svc.recommendations(data)
        kinds = [i['kind'] for i in items]
        self.assertEqual(kinds[:2], ['critical', 'kev'])
        self.assertIn('owasp', kinds)
        self.assertIn('risk_accepted', kinds)
        self.assertNotIn('high', kinds)                         # a Critical is open, so High is not the first call
        self.assertNotIn('clean', kinds)
        critical = items[0]
        self.assertEqual((critical['n'], critical['groups']), (1, [{'label': 'CWE-89: SQL Injection', 'n': 1}]))
        self.assertEqual(items[1]['n'], 1)
        owasp = next(i for i in items if i['kind'] == 'owasp')
        self.assertEqual((owasp['code'], owasp['open'], owasp['critical']), ('A05', 1, 1))
        accepted = next(i for i in items if i['kind'] == 'risk_accepted')
        self.assertEqual((accepted['n'], accepted['first_end']), (1, '2027-03-01'))
        self.assertLessEqual(len(items), 5)
        clean = svc.collect(self.scope(scan_tool=self.fortify, options={'states': ['fixed']}))
        self.assertEqual([i['kind'] for i in svc.recommendations(clean)], ['clean'])

    def test_the_summary_is_printed_with_its_rule(self):
        from services import scan_report_service as svc
        data = svc.collect(self.scope(scan_tool=self.fortify, options={'min_severity': 'Info'}))
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        text = pdf_text(svc.render_pdf(data, 'en'))
        self.assertIn('Overall risk level', text)
        self.assertIn('Rule: Critical when an open Critical finding exists', text)
        self.assertIn('Fix the 1 open Critical findings first', text)
        # pypdf breaks the extracted text at line ends, so the words asserted on sit inside one printed line
        self.assertIn('exploited in the wild', text)
        self.assertIn('Mar 1, 2027', text)
        self.assertIn('under an approved risk acceptance', text)


class SegmentTestCase(unittest.TestCase):
    """Part 6: a scanner's `<pre>` blocks (Fortify's "Vulnerable Code") are kept as code, in order, bounded."""

    def test_prose_and_code_blocks_keep_their_order(self):
        from services.scan_report_service import _segments
        raw = ('<p>CSP is &lt;b&gt;missing&lt;/b&gt;.</p>\n\n<h4>Vulnerable Code (<code>src/A.java:63</code>)</h4>\n'
               '<pre><code class="language-java">    62:     @Bean\n&gt;&gt;  63:     public X y() {\n</code></pre>'
               '<p>Afterwards.</p>')
        parts = _segments(raw, 1800)
        self.assertEqual([p['kind'] for p in parts], ['p', 'code', 'p'])
        self.assertEqual(parts[0]['text'], 'CSP is <b>missing</b>.')
        self.assertEqual(parts[1]['caption'], 'src/A.java:63')
        self.assertEqual(parts[1]['lines'], ['    62:     @Bean', '>>  63:     public X y() {'])
        self.assertEqual(parts[2]['text'], 'Afterwards.')

    def test_code_is_bounded_and_wrapped_prose_is_bounded_too(self):
        from services.scan_report_service import _CODE_LINES_MAX, _CODE_WIDTH, _segments
        code = '\n'.join(f'line {i} ' + 'x' * 150 for i in range(40))
        parts = _segments(f'<pre>{code}</pre>', 100)
        self.assertEqual(len(parts), 1)
        lines = parts[0]['lines']
        self.assertEqual(lines[-1], '…')
        self.assertEqual(len(lines), _CODE_LINES_MAX + 1)
        self.assertTrue(all(len(line) <= _CODE_WIDTH for line in lines))
        self.assertTrue(lines[1].startswith('    '))                # the continuation of a wrapped line is indented
        prose = _segments('<p>' + 'word ' * 100 + '</p>', 50)
        self.assertEqual(len(prose), 1)
        self.assertTrue(prose[0]['text'].endswith('…'))
        self.assertEqual(_segments('', 100), [])
        self.assertEqual(_segments('<pre>   \n\n</pre>', 100), [])


class Rpt05TestCase(_Base):
    """RPT-05: the gaps against Fortify's own report: issues by category, the clean scan's warning count, "new in this
    run", and the indentation of code in the PDF."""

    def collect(self, tool='fortify', **opts):
        from services import scan_report_service as svc
        options = {'min_severity': 'Info', **opts}
        scan_tool = {'fortify': self.fortify, 'trivy': self.trivy, None: None}[tool]
        return svc.collect(self.scope(scan_tool=scan_tool, options=options))

    def set_outcome(self, imp, finding, outcome):
        from models.native import NativeFindingObservation
        row = self.db.session.query(NativeFindingObservation).filter_by(test_import_id=imp.id,
                                                                        finding_id=finding.id).one()
        row.outcome = outcome
        self.db.session.commit()

    def html_of(self, data, language='en'):
        from services import scan_report_service as svc
        html = []

        def fake(source, dest=None, **_kw):
            html.append(source.getvalue().decode('utf-8'))
            return _Result()
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        with patch('services.scan_report_service.pisa.CreatePDF', side_effect=fake):
            svc.render_pdf(data, language)
        return html[0]

    # -- issues by category --------------------------------------------------------------------------------------

    def test_the_categories_are_counted_by_severity_open_first(self):
        section = self.collect()['categories']
        rows = {c['name']: c for c in section['rows']}
        self.assertEqual([c['name'] for c in section['rows']],
                         ['SQL Injection', 'Cross-Site Scripting', 'Access Control', 'Hardcoded Password',
                          'Weak Encryption'])
        self.assertEqual((rows['SQL Injection']['open']['Critical'], rows['SQL Injection']['open_count']), (1, 1))
        self.assertEqual(rows['SQL Injection']['cwe'], 'CWE-89')
        self.assertEqual((rows['Weak Encryption']['open_count'], rows['Weak Encryption']['count']), (0, 1))
        self.assertEqual(rows['Weak Encryption']['total']['High'], 1)
        self.assertEqual((section['uncategorised'], section['more'], section['total']), (0, 0, 5))

    def test_every_finding_is_in_a_category_or_counted_as_without_one(self):
        data = self.collect(tool=None)
        section = data['categories']
        self.assertEqual(sum(c['count'] for c in section['rows']) + section['uncategorised'], data['counts']['total'])
        self.assertEqual(section['uncategorised'], 1)                  # the Trivy finding names no category

    def test_a_scope_without_a_category_has_no_table(self):
        self.assertIsNone(self.collect(tool='trivy')['categories'])

    def test_the_category_table_is_in_the_document_in_both_languages(self):
        data = self.collect()
        for language, words in (('en', ('Issues by category', 'SQL Injection', 'Cross-Site Scripting')),
                                ('tr', ('Kategoriye göre sorunlar', 'SQL Injection', 'Cross-Site Scripting'))):
            with self.subTest(language=language):
                html = self.html_of(copy.deepcopy(data), language)
                for word in words:
                    self.assertIn(word, html)
        self.assertNotIn('Issues by category', self.html_of(self.collect(tool='trivy')))

    def test_the_rows_are_bounded_and_the_rest_counted(self):
        from services import scan_report_service as svc
        rows = [{'category': f'CWE-1: Category {n:03d}', 'severity': 'Low', 'state': 'open', 'cwe': 'CWE-1'}
                for n in range(svc._CATEGORY_ROWS_MAX + 7)]
        section = svc._category_section(rows)
        self.assertEqual(len(section['rows']), svc._CATEGORY_ROWS_MAX)
        self.assertEqual((section['more'], section['total']), (7, svc._CATEGORY_ROWS_MAX + 7))

    # -- warnings of a clean scan ----------------------------------------------------------------------------------

    def with_meta(self, **changes):
        meta = dict(self.new_import.scan_metadata)
        meta.pop('warnings', None)
        meta.update(changes)
        self.new_import.scan_metadata = meta
        self.db.session.commit()

    def test_a_scan_with_zero_warnings_says_none_reported(self):
        self.with_meta(warnings_count=0)
        html = self.html_of(self.collect(appendix_b=True))
        self.assertIn('None reported', html)

    def test_a_scan_that_recorded_no_count_still_says_not_recorded(self):
        self.with_meta()
        self.assertNotIn('None reported', self.html_of(self.collect(appendix_b=True)))

    def test_the_turkish_report_says_it_in_turkish(self):
        self.with_meta(warnings_count=0)
        self.assertIn('Bildirilen uyarı yok', self.html_of(self.collect(appendix_b=True), 'tr'))

    # -- new in this run -------------------------------------------------------------------------------------------

    def test_new_in_the_run_counts_the_listed_findings_the_run_saw_first(self):
        self.set_outcome(self.new_import, self.f_open, 'new')
        self.set_outcome(self.new_import, self.f_ra, 'new')
        counts = self.collect()['counts']
        self.assertEqual((counts['new_in_run'], counts['new_runs']), (2, 1))

    def test_a_filter_narrows_it_like_every_other_number(self):
        self.set_outcome(self.new_import, self.f_open, 'new')
        self.set_outcome(self.new_import, self.f_ra, 'new')
        self.assertEqual(self.collect(states=['open'])['counts']['new_in_run'], 1)

    def test_a_chosen_run_counts_that_run_only_and_zero_is_a_number(self):
        from services import scan_report_service as svc
        self.set_outcome(self.new_import, self.f_open, 'new')
        data = svc.collect(self.scope(test_import=self.old_import, options={'min_severity': 'Info'}))
        self.assertEqual((data['counts']['new_in_run'], data['counts']['new_runs']), (0, 1))

    def test_the_current_state_has_no_this_run(self):
        self.assertIsNone(self.collect(run='current')['counts']['new_in_run'])

    def test_several_scanners_count_the_latest_run_of_each(self):
        self.set_outcome(self.new_import, self.f_open, 'new')
        counts = self.collect(tool=None)['counts']
        self.assertEqual((counts['new_in_run'], counts['new_runs']), (2, 2))      # f_open, and Trivy's own 'new'

    def test_the_summary_says_it(self):
        self.set_outcome(self.new_import, self.f_open, 'new')
        self.assertIn('Findings first reported in this run: 1.', self.html_of(self.collect()))
        self.assertNotRegex(self.html_of(self.collect()), r'\.Findings first reported')   # a space after the date sentence
        self.assertIn('Findings first reported in the latest run of each scanner: 2.',
                      self.html_of(self.collect(tool=None)))
        self.assertIn('Bu koşuda ilk kez bildirilen bulgular: 1.', self.html_of(self.collect(), 'tr'))
        self.assertNotIn('first reported in', self.html_of(self.collect(run='current')))

    # -- code indentation ------------------------------------------------------------------------------------------

    def test_code_lines_keep_their_leading_whitespace(self):
        from services.scan_report_service import _segments
        raw = '<pre><code>\n\tif (x) {\n\t\ty();\n  }\n   last</code></pre>'
        self.assertEqual(_segments(raw, 1800)[0]['lines'], ['    if (x) {', '        y();', '  }', '   last'])

    def test_the_pdf_draws_the_indentation_of_a_code_block(self):
        from services import scan_report_service as svc
        row = self.db.session.get(type(self.f_open), self.f_open.id)
        row.description = ('<p>Example:</p>\n\n<pre><code>def f():\n    return 1\n        deep()\n  half()</code></pre>')
        self.db.session.commit()
        from pypdf import PdfReader
        pdf = svc.render_pdf(self.collect(), 'en')
        text = '\n'.join(page.extract_text(extraction_mode='layout') or '' for page in PdfReader(io.BytesIO(pdf)).pages)
        indent = {}
        for line in text.split('\n'):
            for word in ('def f():', 'return 1', 'deep()', 'half()'):
                if line.strip() == word:
                    indent[word] = len(line) - len(line.lstrip())
        self.assertEqual(set(indent), {'def f():', 'return 1', 'deep()', 'half()'})
        self.assertLess(indent['def f():'], indent['half()'])
        self.assertLess(indent['half()'], indent['return 1'])
        self.assertLess(indent['return 1'], indent['deep()'])


if __name__ == '__main__':
    unittest.main()
