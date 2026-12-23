"""RPT-01 part 4: the scan report routes, form, history, status, download, verify page and entry points.

PostgreSQL (`pg_support`), the real app, real grants. What is checked:

* K1 (user decision): admin, sec_admin and a project's owners (a project grant or a portfolio grant) open the form,
  request, see the detail and the status, and download; a maintainer, developer, viewer, a user with no grant and the
  owner of another project do none of it (the app's redirect on the form, 404 on a report's own routes as for a
  missing one, review 088), on every endpoint. The list shows an owner their own
  projects' reports only; without an owner grant it is empty, and an empty scope reads nothing.
* The environment must belong to the project in the URL (404), resolved through `NativeEnvironment.product_id`.
* K3: the request only queues (303 to the detail page, `scan_report_requested` audited with the person as actor); the
  pending cap per person; the per-user rate limit; CSRF; `/status` JSON; 409 before ready; the download's headers and
  its `scan_report_downloaded` audit.
* K4: the verify page answers match or mismatch for a file or a pasted hash, and names the project only to someone
  who may open the report.
* The project page shows Generate report and the import row's Report link to an owner and not to a maintainer
  (asserted on the endpoint URLs, not on markup).
* End to end with the real services: request through the route, `scan_report_jobs.run_sweep`, status ready, the
  downloaded PDF's SHA-256 is the stored one, and the requester got one e-mail (captured, not sent).
"""
import datetime as dt
import hashlib
import html
import io
import os
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402

PDF = b'%PDF-1.4\n% RPT-01 route test\n%%EOF\n'

ALLOWED = ('rpt-admin', 'rpt-secadmin', 'rpt-owner', 'rpt-po-owner')
DENIED = ('rpt-maint', 'rpt-dev', 'rpt-viewer', 'rpt-stranger', 'rpt-owner2')


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()
        with self.app.app_context():
            from models import db
            self.app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'en')
            self.world(db)

    def tearDown(self):
        with self.app.app_context():
            from models import db
            db.session.remove()

    # -- data ----------------------------------------------------------------------------------------------------

    def world(self, db):
        """Two portfolios. P1 (portfolio 1) has environments E1 and E1b, P2 (portfolio 2) has E2. A Fortify stream
        with one run and two findings on E1 and on E2. Grants on P1: owner, maintainer, developer, viewer; an owner
        of portfolio 1 (so of P1, not of P2); an owner of P2. The environments' old engagement link is NULL: only
        `product_id` ties them to their project."""
        from models.dashboard import User
        from models.native import (NativeEnvironment, NativeFinding, NativeFindingObservation, NativeProduct,
                                   NativeProductMember, NativeProject, NativeProjectMember, NativeScanTool,
                                   NativeTest, NativeTestImport)
        s = db.session
        for uid, role in (('rpt-admin', 'admin'), ('rpt-secadmin', 'sec_admin'), ('rpt-owner', 'user'),
                          ('rpt-po-owner', 'po'), ('rpt-maint', 'user'), ('rpt-dev', 'user'),
                          ('rpt-viewer', 'user'), ('rpt-stranger', 'user'), ('rpt-owner2', 'user')):
            user = User(id=uid, name=uid.replace('-', ' ').title(), email=f'{uid}@example.com')
            user.role = role
            user.locale = 'en'
            s.add(user)
        portfolio1, portfolio2 = NativeProduct(name='rpt-portfolio-1'), NativeProduct(name='rpt-portfolio-2')
        s.add_all([portfolio1, portfolio2])
        s.flush()
        p1 = NativeProject(name='rpt-project-one', prod_type_id=portfolio1.id)
        p2 = NativeProject(name='rpt-project-two', prod_type_id=portfolio2.id)
        s.add_all([p1, p2])
        s.flush()
        e1 = NativeEnvironment(name='Release', product_id=p1.id, project_id=None)
        e1b = NativeEnvironment(name='Staging', product_id=p1.id, project_id=None)
        e2 = NativeEnvironment(name='Other Release', product_id=p2.id, project_id=None)
        s.add_all([e1, e1b, e2])
        s.flush()
        tool = NativeScanTool(name='Fortify Scan', category='sast')
        s.add(tool)
        s.flush()
        imports = []
        for env in (e1, e2):
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='Fortify Scan',
                              branch_tag='release/1.0', scan_date=dt.date(2026, 10, 1))
            s.add(test)
            s.flush()
            imp = NativeTestImport(test_id=test.id, created=dt.datetime(2026, 10, 1, 9, 0), status='ok',
                                   findings_parsed=2)
            s.add(imp)
            s.flush()
            for title, severity in (('CWE-89: SQL Injection (src/A.java:10)', 'High'),
                                    ('CWE-79: Cross-Site Scripting (src/B.java:20)', 'Medium')):
                finding = NativeFinding(test_id=test.id, title=title, severity=severity, active=True,
                                        date=dt.date(2026, 10, 1), created=dt.datetime(2026, 10, 1, 9, 0),
                                        description='Tainted input reaches a sink.', mitigation='Validate it.')
                s.add(finding)
                s.flush()
                s.add(NativeFindingObservation(test_import_id=imp.id, finding_id=finding.id, test_id=test.id,
                                               environment_id=env.id, scan_tool_id=tool.id, outcome='new',
                                               scan_date=dt.date(2026, 10, 1)))
            imports.append(imp)
        for uid, level in (('rpt-owner', 'owner'), ('rpt-maint', 'maintainer'), ('rpt-dev', 'developer'),
                           ('rpt-viewer', 'viewer')):
            s.add(NativeProjectMember(product_id=p1.id, user_id=uid, access_level=level))
        s.add(NativeProductMember(product_type_id=portfolio1.id, user_id='rpt-po-owner', access_level='owner'))
        s.add(NativeProjectMember(product_id=p2.id, user_id='rpt-owner2', access_level='owner'))
        s.commit()
        self.p1, self.p2 = p1.id, p2.id
        self.e1, self.e1b, self.e2 = e1.id, e1b.id, e2.id
        self.tool = tool.id
        self.i1, self.i2 = imports[0].id, imports[1].id
        self.r1 = self.report(db, p1.id, e1.id, 'rpt-owner')
        self.r2 = self.report(db, p2.id, e2.id, 'rpt-owner2')
        self.r3 = self.report(db, p1.id, e1.id, 'rpt-admin', status='ready', pdf=PDF)

    def report(self, db, project_id, environment_id, requester, status='queued', pdf=None):
        from models.native import NativeScanReport
        row = NativeScanReport(report_no=NativeScanReport.next_report_no(db.session), revision=1,
                               environment_id=environment_id, project_id=project_id, language='en',
                               options={'run': 'latest', 'states': ['open'], 'min_severity': 'Low', 'detail': True,
                                        'appendix_b': False},
                               status=status, requested_by_id=requester)
        if pdf is not None:
            row.pdf_data, row.pdf_sha256, row.size_bytes = pdf, hashlib.sha256(pdf).hexdigest(), len(pdf)
            row.snapshot_sha256 = 'a' * 64
            row.generated_at = row.finished_at = dt.datetime(2026, 10, 7, 12, 0)
        db.session.add(row)
        db.session.commit()
        return row.id

    def client_as(self, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def form(self, environment_id=None, **overrides):
        data = {'environment_id': str(environment_id or self.e1), 'run': 'latest', 'states': ['open', 'fixed'],
                'min_severity': 'Low', 'detail': '1', 'language': 'en', 'classification': '', 'prepared_for': 'ACME',
                'title': ''}
        data.update(overrides)
        return data

    def new_url(self, project_id=None):
        return f'/reports/scan/project/{project_id or self.p1}/new'

    def count_reports(self):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            return db.session.query(NativeScanReport).count()

    def audits(self, action):
        with self.app.app_context():
            from models import db
            from models.dashboard import AuditLog
            return [(a.actor_type, a.user_id, a.target_type, a.target_id, a.detail)
                    for a in db.session.query(AuditLog).filter(AuditLog.action == action).order_by(AuditLog.id)]

    def assertDenied(self, response):
        """The app's usual answer to a missing grant: a redirect to the dashboard with a flash."""
        from urllib.parse import urlparse
        self.assertEqual(response.status_code, 302, response.status_code)
        self.assertEqual(urlparse(response.headers['Location']).path, '/', response.headers['Location'])

    def assertHidden(self, response):
        """Review 088: a report or schedule the caller may not open answers exactly as a missing one, 404."""
        self.assertEqual(response.status_code, 404, response.status_code)


# -- K1 ---------------------------------------------------------------------------------------------------------

class ScanReportAccessTest(_Base):

    def test_admin_sec_admin_and_owners_reach_every_endpoint(self):
        for uid in ALLOWED:
            with self.subTest(user=uid):
                client = self.client_as(uid)
                self.assertEqual(client.get(self.new_url()).status_code, 200)
                self.assertEqual(client.get(f'{self.new_url()}?environment_id={self.e1}').status_code, 200)
                posted = client.post(self.new_url(), data=self.form())
                self.assertEqual(posted.status_code, 303, posted.get_data(as_text=True)[:500])
                self.assertEqual(client.get(f'/reports/scan/{self.r1}/').status_code, 200)
                status = client.get(f'/reports/scan/{self.r1}/status')
                self.assertEqual((status.status_code, status.get_json()['status']), (200, 'queued'))
                self.assertEqual(client.get(f'/reports/scan/{self.r1}/download').status_code, 409)
                self.assertEqual(client.get(f'/reports/scan/{self.r3}/download').status_code, 200)
                self.assertEqual(client.get(f'/reports/scan/{self.r3}/preview').status_code, 200)

    def test_maintainer_developer_viewer_and_strangers_reach_none(self):
        before = self.count_reports()
        for uid in DENIED:
            with self.subTest(user=uid):
                client = self.client_as(uid)
                self.assertDenied(client.get(self.new_url()))
                self.assertDenied(client.get(f'{self.new_url()}?environment_id={self.e1}'))
                self.assertDenied(client.post(self.new_url(), data=self.form()))
                self.assertHidden(client.get(f'/reports/scan/{self.r1}/'))
                self.assertHidden(client.get(f'/reports/scan/{self.r1}/status'))
                self.assertHidden(client.get(f'/reports/scan/{self.r3}/download'))
                self.assertHidden(client.get(f'/reports/scan/{self.r3}/preview'))
        self.assertEqual(self.count_reports(), before)
        self.assertEqual(self.audits('scan_report_downloaded'), [])

    def test_an_owner_of_one_project_reaches_nothing_of_another(self):
        client = self.client_as('rpt-owner')
        self.assertDenied(client.get(self.new_url(self.p2)))
        self.assertDenied(client.post(self.new_url(self.p2), data=self.form(self.e2)))
        self.assertHidden(client.get(f'/reports/scan/{self.r2}/'))
        self.assertHidden(client.get(f'/reports/scan/{self.r2}/status'))
        self.assertHidden(client.get(f'/reports/scan/{self.r2}/download'))

    def test_the_owner_list_shows_their_projects_only(self):
        def listed(uid):
            body = self.client_as(uid).get('/reports/scan/').get_data(as_text=True)
            return {rid for rid in (self.r1, self.r2, self.r3) if f'data-scan-report-row="{rid}"' in body}
        self.assertEqual(listed('rpt-owner'), {self.r1, self.r3})
        self.assertEqual(listed('rpt-po-owner'), {self.r1, self.r3})
        self.assertEqual(listed('rpt-owner2'), {self.r2})
        self.assertEqual(listed('rpt-admin'), {self.r1, self.r2, self.r3})
        self.assertEqual(listed('rpt-secadmin'), {self.r1, self.r2, self.r3})

    def test_without_an_owner_grant_the_list_is_empty(self):
        for uid in ('rpt-maint', 'rpt-dev', 'rpt-viewer', 'rpt-stranger'):
            with self.subTest(user=uid):
                response = self.client_as(uid).get('/reports/scan/')
                self.assertEqual(response.status_code, 200)
                self.assertNotIn('data-scan-report-row', response.get_data(as_text=True))
                self.assertNotIn('data-scan-report-list', response.get_data(as_text=True))

    def test_an_empty_scope_reads_nothing_and_is_not_no_restriction(self):
        from routes.reports import _scan_report_rows
        from services.access_service import project_scope_at_level
        with self.app.app_context():
            from models import db
            from models.dashboard import User
            self.assertEqual(project_scope_at_level(db.session.get(User, 'rpt-maint'), 'owner'), [])
            self.assertEqual(project_scope_at_level(db.session.get(User, 'rpt-owner'), 'owner'), [self.p1])
            self.assertIsNone(project_scope_at_level(db.session.get(User, 'rpt-secadmin'), 'owner'))
            with patch.object(db.session, 'query', side_effect=AssertionError('an empty scope must not query')):
                self.assertEqual(_scan_report_rows([]), ([], 0))
            rows, total = _scan_report_rows(None)
            self.assertEqual(total, 3)

    def test_the_capability_follows_k1(self):
        from services.action_capability_service import ActionCapabilityService
        with self.app.app_context():
            from models import db
            from models.dashboard import User
            for uid, expected in (('rpt-admin', True), ('rpt-secadmin', True), ('rpt-owner', True),
                                  ('rpt-po-owner', True), ('rpt-maint', False), ('rpt-dev', False),
                                  ('rpt-viewer', False), ('rpt-stranger', False), ('rpt-owner2', False)):
                user = db.session.get(User, uid)
                decision = ActionCapabilityService.get_project_capabilities(db.session, user, self.p1)['scan_report']
                self.assertEqual(bool(decision), expected, uid)


# -- scope, request, status, download ---------------------------------------------------------------------------

class ScanReportRequestTest(_Base):

    def test_an_environment_of_another_project_is_404(self):
        admin = self.client_as('rpt-admin')
        self.assertEqual(admin.get(f'{self.new_url()}?environment_id={self.e2}').status_code, 404)
        before = self.count_reports()
        self.assertEqual(admin.post(self.new_url(), data=self.form(self.e2)).status_code, 404)
        self.assertEqual(self.client_as('rpt-owner').post(self.new_url(), data=self.form(self.e2)).status_code, 404)
        self.assertEqual(self.count_reports(), before)

    def test_an_unknown_report_is_404_for_admin(self):
        self.assertEqual(self.client_as('rpt-admin').get('/reports/scan/999999/').status_code, 404)

    def test_the_request_needs_a_csrf_token(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        before = self.count_reports()
        self.assertEqual(self.client_as('rpt-owner').post(self.new_url(), data=self.form()).status_code, 400)
        self.assertEqual(self.count_reports(), before)

    def test_the_request_queues_audits_and_answers_303(self):
        response = self.client_as('rpt-owner').post(self.new_url(), data=self.form(run=f'import:{self.i1}'))
        self.assertEqual(response.status_code, 303)
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            row = db.session.query(NativeScanReport).order_by(NativeScanReport.id.desc()).first()
            self.assertTrue(response.headers['Location'].endswith(f'/reports/scan/{row.id}/'))
            self.assertEqual((row.status, row.requested_by_id, row.project_id, row.environment_id),
                             ('queued', 'rpt-owner', self.p1, self.e1))
            self.assertEqual((row.test_import_id, row.scan_tool_id, row.prepared_for), (self.i1, self.tool, 'ACME'))
            self.assertEqual(row.options['states'], ['open', 'fixed'])
            self.assertIsNone(row.pdf_sha256)
            report_no = row.report_no
        (actor_type, user_id, target_type, target_id, detail), = self.audits('scan_report_requested')
        self.assertEqual((actor_type, user_id, target_type, target_id), ('human', 'rpt-owner', 'environment',
                                                                          str(self.e1)))
        self.assertIn(report_no, detail)
        page = self.client_as('rpt-owner').get(response.headers['Location']).get_data(as_text=True)
        self.assertIn('data-scan-report-status-url="/reports/scan/', page)
        self.assertIn(report_no, page)

    def test_the_grouping_choice_goes_into_the_request(self):
        body = self.client_as('rpt-owner').get(self.new_url(), query_string={'environment_id': self.e1}).get_data(as_text=True)
        self.assertIn('name="group_by"', body)
        self.assertIn('<option value="severity" selected>', body)
        self.assertIn('value="owasp2025"', body)
        response = self.client_as('rpt-owner').post(self.new_url(), data=self.form(group_by='owasp2025'))
        self.assertEqual(response.status_code, 303)
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            row = db.session.query(NativeScanReport).order_by(NativeScanReport.id.desc()).first()
            self.assertEqual(row.options['group_by'], 'owasp2025')
        page = self.client_as('rpt-owner').get(response.headers['Location']).get_data(as_text=True)
        self.assertIn('OWASP Top 10 2025 category', page)              # the detail page names the choice
        before = self.count_reports()
        response = self.client_as('rpt-owner').post(self.new_url(), data=self.form(group_by='colour'))
        self.assertEqual(response.status_code, 400)
        self.assertIn('Unknown grouping: colour.', response.get_data(as_text=True))
        self.assertEqual(self.count_reports(), before)

    def test_the_compliance_appendix_is_an_option_that_generate_again_carries(self):
        """RPT-07 part 3: off by default (K1); the regulatory context is only ever on beside the appendix."""
        from models import db
        from models.native import NativeScanReport
        body = self.client_as('rpt-owner').get(self.new_url(), query_string={'environment_id': self.e1}).get_data(as_text=True)
        self.assertIn('name="compliance"', body)
        self.assertIn('name="regulatory_context"', body)
        self.assertNotRegex(body, r'name="compliance"[^>]*checked')
        self.assertRegex(body, r'name="regulatory_context"[^>]*disabled')

        def newest():
            with self.app.app_context():
                return dict(db.session.query(NativeScanReport).order_by(NativeScanReport.id.desc()).first().options)
        from werkzeug.datastructures import MultiDict
        from routes.reports import _form_choices
        from services import scan_report_service as svc
        for posted, expected in ((self.form(), (False, False)), (self.form(compliance='1'), (True, False)),
                                 (self.form(compliance='1', regulatory_context='1'), (True, True)),
                                 (self.form(regulatory_context='1'), (False, False))):
            options = svc.normalize_options(_form_choices(MultiDict(posted))[0])
            self.assertEqual((options['compliance'], options['regulatory_context']), expected)
        client = self.client_as('rpt-owner')
        self.assertEqual(client.post(self.new_url(), data=self.form(compliance='1', regulatory_context='1')).status_code, 303)
        self.assertEqual((newest()['compliance'], newest()['regulatory_context']), (True, True))

        with self.app.app_context():
            row = db.session.get(NativeScanReport, self.r3)
            row.options = {**row.options, 'compliance': True, 'regulatory_context': True}
            db.session.commit()
        page = client.get(f'/reports/scan/{self.r3}/').get_data(as_text=True)
        self.assertIn('Appendix: compliance mapping (PCI DSS v4.0.1, ISO/IEC 27001:2022)', page)
        self.assertIn('with the regulatory context for T\u00fcrkiye', page)
        self.assertIn('<input type="hidden" name="compliance" value="1">', page)
        self.assertIn('<input type="hidden" name="regulatory_context" value="1">', page)
        plain = client.get(f'/reports/scan/{self.r1}/').get_data(as_text=True)
        self.assertNotIn('name="compliance"', plain)

    def test_a_bad_choice_is_refused_with_the_form_kept(self):
        before = self.count_reports()
        response = self.client_as('rpt-owner').post(self.new_url(), data=self.form(states=[]))
        self.assertEqual(response.status_code, 400)
        body = response.get_data(as_text=True)
        self.assertIn('data-scan-report-error', body)
        self.assertIn('Choose at least one finding state.', body)
        self.assertIn('value="ACME"', body)
        self.assertEqual(self.count_reports(), before)

    def test_a_person_with_three_reports_waiting_is_refused(self):
        with self.app.app_context():
            from models import db
            for _ in range(2):          # r1 is already queued for rpt-owner
                self.report(db, self.p1, self.e1, 'rpt-owner')
        before = self.count_reports()
        response = self.client_as('rpt-owner').post(self.new_url(), data=self.form())
        self.assertEqual(response.status_code, 429)
        self.assertIn('data-scan-report-error', response.get_data(as_text=True))
        self.assertEqual(self.count_reports(), before)
        # Someone else is not held up by it.
        self.assertEqual(self.client_as('rpt-po-owner').post(self.new_url(), data=self.form()).status_code, 303)

    def test_the_request_is_rate_limited_per_user(self):
        owner = self.client_as('rpt-owner')
        codes = [owner.post(self.new_url(), data=self.form(self.e2)).status_code for _ in range(3)]
        self.assertEqual(codes, [404, 404, 404])
        self.assertEqual(owner.post(self.new_url(), data=self.form(self.e2)).status_code, 429)
        self.assertEqual(self.client_as('rpt-admin').post(self.new_url(), data=self.form(self.e2)).status_code, 404)

    def test_status_json(self):
        client = self.client_as('rpt-owner')
        state = client.get(f'/reports/scan/{self.r1}/status').get_json()
        self.assertEqual({k: state[k] for k in ('status', 'ready', 'finished', 'error')},
                         {'status': 'queued', 'ready': False, 'finished': False, 'error': None})
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            row = db.session.get(NativeScanReport, self.r1)
            row.status, row.error = 'failed', 'The report could not be generated (reference abc).'
            row.error_i18n = {'msgid': 'The report could not be generated (reference %(reference)s).',
                              'params': {'reference': 'abc'}}
            row.finished_at = dt.datetime(2026, 10, 7, 12, 5)
            db.session.commit()
        state = client.get(f'/reports/scan/{self.r1}/status').get_json()
        self.assertEqual((state['status'], state['finished'], state['error']),
                         ('failed', True, 'The report could not be generated (reference abc).'))
        self.assertEqual(state['finished_at'], '2026-10-07T12:05:00')

    def test_download_is_409_before_ready_and_audited_when_ready(self):
        client = self.client_as('rpt-owner')
        refused = client.get(f'/reports/scan/{self.r1}/download')
        self.assertEqual((refused.status_code, refused.get_json()['error']), (409, 'not_ready'))
        response = client.get(f'/reports/scan/{self.r3}/download')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, 'application/pdf')
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            report_no = db.session.get(NativeScanReport, self.r3).report_no
        self.assertEqual(response.headers['Content-Disposition'], f'attachment; filename="{report_no}.pdf"')
        self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
        self.assertIn('no-store', response.headers['Cache-Control'])
        self.assertEqual(response.data, PDF)
        preview = client.get(f'/reports/scan/{self.r3}/preview')
        self.assertEqual(preview.headers['Content-Disposition'], f'inline; filename="{report_no}.pdf"')
        audits = self.audits('scan_report_downloaded')
        self.assertEqual([(a[0], a[1], a[2], a[3]) for a in audits],
                         [('human', 'rpt-owner', 'scan_report', str(self.r3))] * 2)
        self.assertEqual(self.audits('scan_report_downloaded')[0][4], f'{report_no} (downloaded)')


# -- K4 ---------------------------------------------------------------------------------------------------------

class ScanReportVerifyTest(_Base):

    def report_no(self, report_id):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            return db.session.get(NativeScanReport, report_id).report_no

    def verify(self, uid, report_no, payload=None, sha256=None):
        data = {'report_no': report_no}
        if payload is not None:
            data['file'] = (io.BytesIO(payload), 'report.pdf')
        if sha256 is not None:
            data['sha256'] = sha256
        response = self.client_as(uid).post('/reports/scan/verify', data=data, content_type='multipart/form-data')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_page_needs_a_login(self):
        self.assertEqual(self.app.test_client().get('/reports/scan/verify').status_code, 302)

    def test_the_file_matches_and_a_changed_file_does_not(self):
        number = self.report_no(self.r3)
        self.assertIn('data-status-band="scan-report-verify-match"', self.verify('rpt-owner', number, PDF))
        self.assertIn('data-status-band="scan-report-verify-mismatch"',
                      self.verify('rpt-owner', number, PDF + b'tampered'))
        self.assertIn('data-status-band="scan-report-verify-match"',
                      self.verify('rpt-owner', number.lower(), sha256=hashlib.sha256(PDF).hexdigest().upper()))
        self.assertIn('data-status-band="scan-report-verify-unknown"',
                      self.verify('rpt-admin', 'SR-1999-000001', sha256=hashlib.sha256(PDF).hexdigest()))
        self.assertIn('data-status-band="scan-report-verify-not-ready"',
                      self.verify('rpt-owner', self.report_no(self.r1), sha256=hashlib.sha256(PDF).hexdigest()))
        self.assertIn('data-status-band="scan-report-verify-invalid"', self.verify('rpt-owner', number, sha256='x'))

    def test_a_failed_or_unchanged_report_has_its_own_answer(self):
        """RPT-01-F1: a failed report never says "has not been generated yet"; neither does an unchanged one."""
        with self.app.app_context():
            from models import db
            failed = self.report(db, self.p1, self.e1, 'rpt-owner', status='failed')
            unchanged = self.report(db, self.p1, self.e1, 'rpt-owner', status='unchanged')
        digest = hashlib.sha256(PDF).hexdigest()
        body = self.verify('rpt-owner', self.report_no(failed), sha256=digest)
        self.assertIn('data-status-band="scan-report-verify-failed"', body)
        self.assertNotIn('has not been generated yet', body)
        body = self.verify('rpt-owner', self.report_no(unchanged), sha256=digest)
        self.assertIn('data-status-band="scan-report-verify-unchanged"', body)
        self.assertNotIn('has not been generated yet', body)

    def test_someone_who_may_not_open_the_report_learns_only_match_or_mismatch(self):
        """RPT-01-F1: an unknown number, a report not generated yet, a failed and an unchanged one all read as the
        mismatch answer to someone who may not open the report, so posting numbers counts nothing."""
        with self.app.app_context():
            from models import db
            failed = self.report(db, self.p1, self.e1, 'rpt-owner', status='failed')
            unchanged = self.report(db, self.p1, self.e1, 'rpt-owner', status='unchanged')
        digest = hashlib.sha256(PDF).hexdigest()
        numbers = ('SR-1999-000001', self.report_no(self.r1), self.report_no(failed), self.report_no(unchanged))
        for uid in ('rpt-stranger', 'rpt-owner2', 'rpt-maint'):
            for number in numbers:
                with self.subTest(user=uid, number=number):
                    body = self.verify(uid, number, sha256=digest)
                    self.assertIn('data-status-band="scan-report-verify-mismatch"', body)
                    for other in ('unknown', 'not-ready', 'failed', 'unchanged'):
                        self.assertNotIn(f'data-status-band="scan-report-verify-{other}"', body)
        # A project owner who may open P1's reports gets the full answers for them, but an unknown number is a
        # mismatch to them too: only admin and sec_admin, who may open every report, learn that a number is unused.
        self.assertIn('data-status-band="scan-report-verify-mismatch"',
                      self.verify('rpt-owner', 'SR-1999-000001', sha256=digest))
        self.assertIn('data-status-band="scan-report-verify-unknown"',
                      self.verify('rpt-secadmin', 'SR-1999-000001', sha256=digest))
        # A real match is still a match for anyone.
        self.assertIn('data-status-band="scan-report-verify-match"',
                      self.verify('rpt-stranger', self.report_no(self.r3), PDF))

    def test_the_verify_post_is_rate_limited_per_user(self):
        """RPT-01-F1: its own bucket (`SCAN_REPORT_VERIFY_LIMIT`), per person, POST only."""
        from services import rate_limiter
        self.assertEqual(rate_limiter.SCAN_REPORT_VERIFY_LIMIT, '10 per minute')
        stranger = self.client_as('rpt-stranger')
        data = {'report_no': 'SR-1999-000001', 'sha256': 'x'}
        codes = [stranger.post('/reports/scan/verify', data=data).status_code for _ in range(11)]
        self.assertEqual(codes, [200] * 10 + [429])
        self.assertEqual(stranger.get('/reports/scan/verify').status_code, 200)
        self.assertEqual(self.client_as('rpt-viewer').post('/reports/scan/verify', data=data).status_code, 200)
        # The request form's bucket is a different one.
        self.assertDenied(stranger.post(self.new_url(), data=self.form(self.e2)))

    def test_the_project_is_named_only_to_someone_who_may_open_the_report(self):
        number = self.report_no(self.r3)
        self.assertIn('rpt-project-one', self.verify('rpt-owner', number, PDF))
        stranger = self.verify('rpt-stranger', number, PDF)
        self.assertIn('data-status-band="scan-report-verify-match"', stranger)
        self.assertNotIn('rpt-project-one', stranger)


# -- entry points -----------------------------------------------------------------------------------------------

class ScanReportEntryPointTest(_Base):

    def urls(self):
        from flask import url_for
        with self.app.test_request_context():
            return (html.escape(url_for('reports.scan_report_new', project_id=self.p1)),
                    html.escape(url_for('reports.scan_report_new', project_id=self.p1, environment_id=self.e1,
                                        test_import_id=self.i1)))

    def test_the_project_page_offers_the_report_to_an_owner_only(self):
        button, row_link = self.urls()
        for uid, shown in (('rpt-owner', True), ('rpt-admin', True), ('rpt-maint', False), ('rpt-viewer', False)):
            with self.subTest(user=uid):
                response = self.client_as(uid).get(f'/project/{self.p1}')
                self.assertEqual(response.status_code, 200)
                body = response.get_data(as_text=True)
                self.assertEqual(f'href="{button}"' in body, shown)
                self.assertEqual(f'href="{row_link}"' in body, shown)

    def test_the_form_preselects_the_run_from_the_import_row(self):
        _button, row_link = self.urls()
        body = self.client_as('rpt-owner').get(html.unescape(row_link)).get_data(as_text=True)
        self.assertIn(f'<option value="import:{self.i1}" selected>', body)
        self.assertIn(f'name="environment_id" value="{self.e1}"', body)

    def test_the_sidebar_links_the_history(self):
        from flask import url_for
        with self.app.test_request_context():
            link = url_for('reports.scan_reports')
        body = self.client_as('rpt-dev').get('/reports/scan/').get_data(as_text=True)
        # NAV-01 part 2 (K3): a flat entry of the Analytics section.
        self.assertRegex(body, r'<a href="%s"\s+class="nav-item active" aria-current="page">' % re.escape(link))


# -- end to end -------------------------------------------------------------------------------------------------

class ScanReportMetadataNoticeTest(_Base):
    """Imports made before the parsers recorded `scan_metadata` carry none; the report page says why the PDF prints
    "Not recorded" for their scan details, and says nothing once the run has them."""

    NOTICE = 'data-status-band="scan-report-no-metadata"'

    def set_metadata(self, import_id, value):
        with self.app.app_context():
            from models import db
            from models.native import NativeTestImport
            db.session.get(NativeTestImport, import_id).scan_metadata = value
            db.session.commit()

    def test_an_old_import_without_metadata_gets_the_notice_in_every_status(self):
        owner = self.client_as('rpt-owner')
        queued = owner.get(f'/reports/scan/{self.r1}/').get_data(as_text=True)      # fixture: no metadata anywhere
        self.assertIn(self.NOTICE, queued)
        self.assertIn('Scan details were not recorded for imports made before this version.', queued)
        ready = self.client_as('rpt-admin').get(f'/reports/scan/{self.r3}/').get_data(as_text=True)
        self.assertIn(self.NOTICE, ready)

    def test_an_empty_metadata_object_counts_as_not_recorded(self):
        self.set_metadata(self.i1, {})
        self.assertIn(self.NOTICE, self.client_as('rpt-owner').get(f'/reports/scan/{self.r1}/').get_data(as_text=True))

    def test_a_run_with_metadata_gets_no_notice(self):
        self.set_metadata(self.i1, {'tool_version': '25.4.0', 'files_scanned': 12})
        page = self.client_as('rpt-owner').get(f'/reports/scan/{self.r1}/').get_data(as_text=True)
        self.assertNotIn(self.NOTICE, page)
        # The other environment's report is still on its own old import.
        other = self.client_as('rpt-owner2').get(f'/reports/scan/{self.r2}/').get_data(as_text=True)
        self.assertIn(self.NOTICE, other)

    def test_the_service_counts_the_runs_without_metadata(self):
        self.set_metadata(self.i1, {'tool_version': '25.4.0'})
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            from services import scan_report_service
            self.assertEqual(scan_report_service.runs_without_scan_metadata(
                db.session.get(NativeScanReport, self.r1)), 0)
            self.assertEqual(scan_report_service.runs_without_scan_metadata(
                db.session.get(NativeScanReport, self.r2)), 1)


class ScanReportEndToEndTest(_Base):
    """The real services: no fake of scan_report_service, the real sweep, the real template and xhtml2pdf. Only the
    mail transport is replaced, by a client that keeps the message."""

    def test_request_sweep_ready_download_and_one_mail(self):
        sent = []

        class CapturingMail:
            def send(self, message):
                sent.append(message)

        with self.app.app_context():
            # Only this request's report in the queue: the fixtures' queued rows and the ready one (whose e-mail is
            # still owed) would be swept and mailed too.
            from models import db
            from models.native import NativeScanReport
            db.session.query(NativeScanReport).delete()
            db.session.commit()
            settings = self.app.config['SETTINGS_SERVICE']
            settings.set('APP_MODE', 'production')
            settings.set('DASHBOARD_URL', 'https://dash.example.com')
            from services.branding_service import BrandingService
            BrandingService.invalidate_cache()

        owner = self.client_as('rpt-owner')
        response = owner.post(self.new_url(), data=self.form())
        self.assertEqual(response.status_code, 303)
        report_id = int(response.headers['Location'].rstrip('/').rsplit('/', 1)[1])
        self.assertEqual(owner.get(f'/reports/scan/{report_id}/status').get_json()['status'], 'queued')

        with self.app.app_context(), patch('services.email_service.get_mail_client', return_value=CapturingMail()):
            from models import db
            from services import scan_report_jobs
            stats = scan_report_jobs.run_sweep(db.session)
        # The ready e-mail goes from process_report itself; the sweep's `notified` counts only the retries it sends.
        self.assertEqual((stats['claimed'], stats['ready'], stats['failed']), (1, 1, 0), stats)

        state = owner.get(f'/reports/scan/{report_id}/status').get_json()
        self.assertEqual((state['status'], state['ready'], state['error']), ('ready', True, None), state)
        download = owner.get(f'/reports/scan/{report_id}/download')
        self.assertEqual(download.status_code, 200)
        self.assertTrue(download.data.startswith(b'%PDF'))
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            row = db.session.get(NativeScanReport, report_id)
            self.assertEqual(hashlib.sha256(download.data).hexdigest(), row.pdf_sha256)
            self.assertEqual(len(download.data), row.size_bytes)
            report_no = row.report_no
            self.assertIsNotNone(row.notified_at)

        # The scope is built from the row (part 2's `scope_for_report`): the PDF prints its number and revision, not
        # "Not recorded" (the acceptance run found `resolve_scope` alone leaving the row out).
        with self.app.app_context():
            from pypdf import PdfReader
            from models import db
            from services import scan_report_jobs
            row = db.session.get(NativeScanReport, report_id)
            scope = scan_report_jobs._scope_of(row)
            self.assertEqual((scope.report.id, scope.options['prepared_for']), (report_id, 'ACME'))
            cover = '\n'.join(page.extract_text() or '' for page in PdfReader(io.BytesIO(download.data)).pages[:2])
            self.assertIn(report_no, cover)

        self.assertEqual([m.recipients for m in sent], [['rpt-owner@example.com']])
        to_owner = sent
        self.assertIn(report_no, to_owner[0].subject)
        self.assertIn(f'https://dash.example.com/reports/scan/{report_id}/', to_owner[0].html)
        self.assertEqual(to_owner[0].attachments, [])
        self.assertIn('data-status-band="scan-report-verify-match"', owner.post(
            '/reports/scan/verify', data={'report_no': report_no, 'file': (io.BytesIO(download.data), 'r.pdf')},
            content_type='multipart/form-data').get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
