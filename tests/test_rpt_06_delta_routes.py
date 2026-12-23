"""RPT-06 part 4: the comparison (delta) report's routes, form, pages, entry points, e-mail and queue wiring.

PostgreSQL (`pg_support`), the real app, real grants. What is checked:

* K1: admin, sec_admin and a project's owners (a project grant or a portfolio grant) open the comparison form, post it
  and open a comparison's page; a maintainer, developer, viewer, a user with no grant and the owner of another project
  do none of it, on every endpoint (the app's redirect).
* No scope leak through ids: a report or a run of another environment (of this project or of another one), or an id
  that does not exist, as the baseline or the target is 404, on the form (preselection) and on the post.
* A target that is not later than the baseline is 400 with the form kept, and nothing is written.
* The post queues a `kind='delta'` row with the baseline and target columns, audits `scan_report_requested` with the
  person as actor, and answers 303; the pending cap (429) and the per-person rate limit shared with the environment
  report apply; comparisons count their own revisions.
* The list marks a comparison; its page names the two points and "Generate again" posts the same two points again; a
  deleted baseline reads "No longer exists" and takes "Generate again" away.
* Entry points: the project page (Environments card and import rows) for owners only, and a ready environment
  report's page.
* The ready and failed e-mail of a comparison says so and names the two points.
* What's new and the form's hint.
* The queue: a queued comparison goes through `process_report` to `ready` with the real delta engine, template and
  xhtml2pdf, and one whose baseline report was deleted ends `failed` with the reason, never retried; RPT-04's
  `unchanged` comparison never applies to it.
"""
import datetime as dt
import hashlib
import html
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402

PDF = b'%PDF-1.4\n% RPT-06 route test\n%%EOF\n'
D = dt.datetime
T_A, T_REPORT, T_B = D(2026, 9, 1, 10, 0), D(2026, 9, 2, 12, 0), D(2026, 9, 10, 10, 0)

ALLOWED = ('rpt-admin', 'rpt-secadmin', 'rpt-owner', 'rpt-po-owner')
DENIED = ('rpt-maint', 'rpt-dev', 'rpt-viewer', 'rpt-stranger', 'rpt-owner2')


class CapturingMail:
    def __init__(self):
        self.sent = []

    def send(self, message):
        self.sent.append(message)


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
        """Two portfolios. P1 has environments E1 and E1b, P2 has E2. One Fortify stream per environment. On E1: run A
        observes f1 and f2; a ready environment report R is generated after A; run B sees f1 again, closes f2 and
        finds n1. E1b and E2 each have one run and one ready report of their own. Grants on P1: owner, maintainer,
        developer, viewer; an owner of portfolio 1; an owner of P2. The environments reach their project through
        `product_id` only."""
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
        portfolio1, portfolio2 = NativeProduct(name='delta-portfolio-1'), NativeProduct(name='delta-portfolio-2')
        s.add_all([portfolio1, portfolio2])
        s.flush()
        p1 = NativeProject(name='delta-project-one', prod_type_id=portfolio1.id)
        p2 = NativeProject(name='delta-project-two', prod_type_id=portfolio2.id)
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
        tests = {}
        for env in (e1, e1b, e2):
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='Fortify Scan',
                              branch_tag='release/1.0', scan_date=dt.date(2026, 9, 1))
            s.add(test)
            s.flush()
            tests[env.id] = test

        def run(test, created):
            row = NativeTestImport(test_id=test.id, created=created, status='ok', findings_parsed=2)
            s.add(row)
            s.flush()
            return row

        def finding(test, title, severity, **kw):
            row = NativeFinding(test_id=test.id, title=title, severity=severity, active=kw.pop('active', True),
                                date=dt.date(2026, 9, 1), created=kw.pop('created', T_A),
                                description='Tainted input reaches a sink.', mitigation='Validate it.', **kw)
            s.add(row)
            s.flush()
            return row

        def observe(run_row, finding_row, outcome):
            s.add(NativeFindingObservation(test_import_id=run_row.id, finding_id=finding_row.id,
                                           test_id=run_row.test_id, environment_id=run_row.test.environment_id,
                                           scan_tool_id=tool.id, outcome=outcome,
                                           scan_date=run_row.created.date()))

        t1 = tests[e1.id]
        run_a, run_b = run(t1, T_A), run(t1, T_B)
        f1 = finding(t1, 'CWE-89: SQL Injection (src/A.java:10)', 'High')
        f2 = finding(t1, 'CWE-79: Cross-Site Scripting (src/B.java:20)', 'Medium', active=False,
                     mitigated=D(2026, 9, 10, 10, 0, 5))
        n1 = finding(t1, 'CWE-22: Path Traversal (src/C.java:30)', 'Critical', created=D(2026, 9, 10, 10, 0, 1))
        observe(run_a, f1, 'new')
        observe(run_a, f2, 'new')
        observe(run_b, f1, 'seen_unchanged')
        observe(run_b, f2, 'closed')
        observe(run_b, n1, 'new')
        other_runs = {}
        for env in (e1b, e2):
            r = run(tests[env.id], T_A)
            f = finding(tests[env.id], 'CWE-89: SQL Injection (src/X.java:1)', 'High')
            observe(r, f, 'new')
            other_runs[env.id] = r
        for uid, level in (('rpt-owner', 'owner'), ('rpt-maint', 'maintainer'), ('rpt-dev', 'developer'),
                           ('rpt-viewer', 'viewer')):
            s.add(NativeProjectMember(product_id=p1.id, user_id=uid, access_level=level))
        s.add(NativeProductMember(product_type_id=portfolio1.id, user_id='rpt-po-owner', access_level='owner'))
        s.add(NativeProjectMember(product_id=p2.id, user_id='rpt-owner2', access_level='owner'))
        s.commit()
        self.p1, self.p2 = p1.id, p2.id
        self.e1, self.e1b, self.e2 = e1.id, e1b.id, e2.id
        self.tool = tool.id
        self.run_a, self.run_b = run_a.id, run_b.id
        self.run_e1b, self.run_e2 = other_runs[e1b.id].id, other_runs[e2.id].id
        self.r_ready = self.ready_report(db, p1.id, e1.id)
        self.r_e1b = self.ready_report(db, p1.id, e1b.id)
        self.r_e2 = self.ready_report(db, p2.id, e2.id, requester='rpt-owner2')

    def ready_report(self, db, project_id, environment_id, requester='rpt-admin'):
        """A ready environment report on the latest run, generated after run A (no stored snapshot: its states are
        rebuilt from dates). Its e-mail counts as sent, so a sweep does not mail it again."""
        from models.native import NativeScanReport
        row = NativeScanReport(report_no=NativeScanReport.next_report_no(db.session), revision=1,
                               environment_id=environment_id, project_id=project_id, language='en',
                               options={'run': 'latest', 'states': ['open', 'fixed'], 'min_severity': 'Low',
                                        'detail': True, 'appendix_b': False},
                               status='ready', requested_by_id=requester, pdf_data=PDF,
                               pdf_sha256=hashlib.sha256(PDF).hexdigest(), size_bytes=len(PDF),
                               snapshot_sha256='a' * 64, generated_at=T_REPORT, finished_at=T_REPORT,
                               notified_at=T_REPORT, notify_attempts=1)
        db.session.add(row)
        db.session.commit()
        return row.id

    def client_as(self, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def reset_limits(self):
        with self.app.app_context():
            from services import rate_limiter
            rate_limiter.limiter.reset()

    def form(self, environment_id=None, **overrides):
        data = {'environment_id': str(environment_id or self.e1), 'baseline': f'report:{self.r_ready}',
                'target': 'latest', 'min_severity': '', 'detail': '1', 'language': 'en', 'classification': '',
                'prepared_for': 'ACME', 'title': ''}
        data.update(overrides)
        return data

    def url(self, project_id=None):
        return f'/reports/scan/project/{project_id or self.p1}/delta/new'

    def post(self, uid='rpt-owner', project_id=None, **overrides):
        return self.client_as(uid).post(self.url(project_id), data=self.form(**overrides))

    def delta_rows(self):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            return [(r.id, r.revision, r.baseline_report_id, r.baseline_test_import_id, r.test_import_id,
                     r.scan_tool_id, (r.options or {}).get('baseline'), (r.options or {}).get('target'),
                     r.status, r.requested_by_id)
                    for r in db.session.query(NativeScanReport).filter(NativeScanReport.kind == 'delta')
                    .order_by(NativeScanReport.id)]

    def count_reports(self):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            return db.session.query(NativeScanReport).count()

    def queued_delta(self, requester='rpt-owner', baseline=None, target='latest'):
        """A comparison row queued through the route, its id."""
        response = self.post(requester, baseline=baseline or f'report:{self.r_ready}', target=target)
        self.assertEqual(response.status_code, 303, response.get_data(as_text=True)[:800])
        return int(response.headers['Location'].rstrip('/').rsplit('/', 1)[1])

    def assertDenied(self, response):
        from urllib.parse import urlparse
        self.assertEqual(response.status_code, 302, response.status_code)
        self.assertEqual(urlparse(response.headers['Location']).path, '/', response.headers['Location'])

    def assertHidden(self, response):
        """Review 088: a report or schedule the caller may not open answers exactly as a missing one, 404."""
        self.assertEqual(response.status_code, 404, response.status_code)


# -- K1 ---------------------------------------------------------------------------------------------------------

class DeltaAccessTest(_Base):

    def test_admin_sec_admin_and_owners_reach_the_form_the_post_and_the_page(self):
        for uid in ALLOWED:
            with self.subTest(user=uid):
                client = self.client_as(uid)
                self.assertEqual(client.get(self.url()).status_code, 200)
                page = client.get(f'{self.url()}?environment_id={self.e1}')
                self.assertEqual(page.status_code, 200)
                self.assertIn('data-scan-delta-form', page.get_data(as_text=True))
                posted = client.post(self.url(), data=self.form())
                self.assertEqual(posted.status_code, 303, posted.get_data(as_text=True)[:800])
                report_id = int(posted.headers['Location'].rstrip('/').rsplit('/', 1)[1])
                self.assertEqual(client.get(f'/reports/scan/{report_id}/').status_code, 200)
                self.assertEqual(client.get(f'/reports/scan/{report_id}/status').get_json()['status'], 'queued')
                self.assertEqual(client.get(f'/reports/scan/{report_id}/download').status_code, 409)

    def test_maintainer_developer_viewer_and_strangers_reach_none_of_it(self):
        delta_id = self.queued_delta('rpt-admin')
        before = self.count_reports()
        for uid in DENIED:
            with self.subTest(user=uid):
                client = self.client_as(uid)
                self.assertDenied(client.get(self.url()))
                self.assertDenied(client.get(f'{self.url()}?environment_id={self.e1}'))
                self.assertDenied(client.post(self.url(), data=self.form()))
                self.assertHidden(client.get(f'/reports/scan/{delta_id}/'))
                self.assertHidden(client.get(f'/reports/scan/{delta_id}/status'))
                self.assertHidden(client.get(f'/reports/scan/{delta_id}/download'))
                self.assertHidden(client.get(f'/reports/scan/{delta_id}/preview'))
        self.assertEqual(self.count_reports(), before)

    def test_the_owner_of_another_project_compares_their_own_only(self):
        owner2 = self.client_as('rpt-owner2')
        posted = owner2.post(self.url(self.p2), data=self.form(self.e2, baseline=f'report:{self.r_e2}'))
        self.assertEqual(posted.status_code, 303, posted.get_data(as_text=True)[:800])
        self.assertDenied(owner2.get(f'{self.url(self.p1)}?environment_id={self.e1}'))


# -- ids never widen the scope -----------------------------------------------------------------------------------

class DeltaScopeTest(_Base):

    def foreign_points(self):
        return (f'report:{self.r_e2}', f'report:{self.r_e1b}', f'import:{self.run_e2}', f'import:{self.run_e1b}',
                'report:999999', 'import:999999')

    def test_a_point_of_another_environment_or_project_is_404_as_baseline_and_as_target(self):
        before = self.count_reports()
        for token in self.foreign_points():
            for field, other in (('baseline', f'report:{self.r_ready}'), ('target', f'import:{self.run_a}')):
                with self.subTest(token=token, field=field):
                    self.reset_limits()
                    overrides = {field: token}
                    if field == 'target':
                        overrides['baseline'] = other
                    self.assertEqual(self.post('rpt-admin', **overrides).status_code, 404)
        self.assertEqual(self.count_reports(), before)
        self.assertEqual(self.delta_rows(), [])

    def test_the_form_refuses_a_foreign_preselection_too(self):
        owner = self.client_as('rpt-owner')
        for token in self.foreign_points():
            with self.subTest(token=token):
                self.assertEqual(owner.get(f'{self.url()}?environment_id={self.e1}&baseline={token}').status_code,
                                 404)
                self.assertEqual(owner.get(f'{self.url()}?environment_id={self.e1}&target={token}').status_code,
                                 404)

    def test_an_environment_of_another_project_is_404(self):
        self.assertEqual(self.client_as('rpt-owner').get(f'{self.url()}?environment_id={self.e2}').status_code, 404)
        self.assertEqual(self.post('rpt-admin', environment_id=self.e2, baseline=f'report:{self.r_e2}').status_code,
                         404)

    def test_a_target_not_later_than_the_baseline_is_400_with_the_form_kept(self):
        before = self.count_reports()
        for baseline, target in ((f'import:{self.run_b}', f'import:{self.run_a}'),
                                 (f'import:{self.run_a}', f'import:{self.run_a}')):
            with self.subTest(baseline=baseline, target=target):
                self.reset_limits()
                response = self.post(baseline=baseline, target=target)
                self.assertEqual(response.status_code, 400)
                body = response.get_data(as_text=True)
                self.assertIn('data-scan-report-error', body)
                self.assertIn('value="ACME"', body)
                self.assertIn(f'<option value="{baseline}" selected>', body)
        self.assertEqual(self.count_reports(), before)

    def test_a_point_of_this_environment_that_does_not_fit_is_400(self):
        delta_id = self.queued_delta('rpt-admin')     # a comparison is never a point
        self.reset_limits()
        response = self.post(baseline=f'report:{delta_id}')
        self.assertEqual(response.status_code, 400)
        self.assertIn('Only an environment report can be compared.', response.get_data(as_text=True))
        self.reset_limits()
        missing = self.post(baseline='')
        self.assertEqual(missing.status_code, 400)
        self.assertIn('Choose a baseline', missing.get_data(as_text=True))


# -- the request -------------------------------------------------------------------------------------------------

class DeltaRequestTest(_Base):

    def test_the_post_queues_a_comparison_audits_it_and_answers_303(self):
        response = self.post(baseline=f'report:{self.r_ready}', target=f'import:{self.run_b}')
        self.assertEqual(response.status_code, 303)
        rows = self.delta_rows()
        self.assertEqual(len(rows), 1)
        report_id = rows[0][0]
        self.assertTrue(response.headers['Location'].endswith(f'/reports/scan/{report_id}/'))
        # The baseline report covered every scanner, so the comparison does too (`scan_tool_id` NULL).
        self.assertEqual(rows[0][1:], (1, self.r_ready, None, self.run_b, None, f'report:{self.r_ready}',
                                       f'import:{self.run_b}', 'queued', 'rpt-owner'))
        with self.app.app_context():
            from models import db
            from models.dashboard import AuditLog
            from models.native import NativeScanReport
            row = db.session.get(NativeScanReport, report_id)
            self.assertEqual((row.kind, row.environment_id, row.project_id, row.prepared_for, row.language),
                             ('delta', self.e1, self.p1, 'ACME', 'en'))
            audits = [(a.actor_type, a.user_id, a.target_type, a.target_id, a.detail)
                      for a in db.session.query(AuditLog).filter(AuditLog.action == 'scan_report_requested')]
        self.assertEqual(len(audits), 1)
        actor_type, user_id, target_type, target_id, detail = audits[0]
        self.assertEqual((actor_type, user_id, target_type, target_id), ('human', 'rpt-owner', 'environment',
                                                                          str(self.e1)))
        self.assertIn(row.report_no, detail)
        self.assertIn(f'delta: delta-project-one/Release, all scanners, report:{self.r_ready} → import:{self.run_b}',
                      detail)

    def test_a_run_baseline_writes_the_run_column(self):
        self.post(baseline=f'import:{self.run_a}', target='latest')
        rows = self.delta_rows()
        # A run fixes its stream, so its scanner.
        self.assertEqual([r[2:6] for r in rows], [(None, self.run_a, None, self.tool)])

    def test_comparisons_count_their_own_revisions(self):
        self.queued_delta('rpt-owner')
        self.queued_delta('rpt-admin')
        self.assertEqual([r[1] for r in self.delta_rows()], [1, 2])
        # An environment report of the same environment and scanner is not pushed along by them.
        with self.app.app_context():
            from models import db
            from models.dashboard import User
            from models.native import NativeEnvironment, NativeScanReport, NativeScanTool
            from services import scan_report_service as srs
            env = db.session.get(NativeEnvironment, self.e1)
            tool = db.session.get(NativeScanTool, self.tool)
            scope = srs.resolve_scope(env, scan_tool=tool, options={'run': 'latest'})
            report = srs.enqueue(scope, user=db.session.get(User, 'rpt-admin'))
            self.assertEqual((report.kind, report.revision), (NativeScanReport.KIND_ENVIRONMENT, 1))

    def test_a_person_with_three_reports_waiting_is_refused(self):
        self.queued_delta('rpt-owner')
        self.queued_delta('rpt-owner')
        self.queued_delta('rpt-owner')
        self.reset_limits()
        before = self.count_reports()
        response = self.post('rpt-owner')
        self.assertEqual(response.status_code, 429)
        self.assertIn('data-scan-report-error', response.get_data(as_text=True))
        self.assertEqual(self.count_reports(), before)
        self.assertEqual(self.post('rpt-po-owner').status_code, 303)

    def test_the_rate_limit_is_shared_with_the_environment_report(self):
        owner = self.client_as('rpt-owner')
        env_form = {'environment_id': str(self.e2), 'run': 'latest', 'states': ['open'], 'min_severity': 'Low',
                    'language': 'en'}
        self.assertEqual([owner.post(f'/reports/scan/project/{self.p1}/new', data=env_form).status_code
                          for _ in range(2)], [404, 404])
        self.assertEqual(owner.post(self.url(), data=self.form(self.e2)).status_code, 404)
        self.assertEqual(owner.post(self.url(), data=self.form()).status_code, 429)
        self.assertEqual(self.delta_rows(), [])

    def test_the_request_needs_a_csrf_token(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        self.assertEqual(self.post().status_code, 400)
        self.assertEqual(self.delta_rows(), [])

    def test_the_form_preselects_the_newest_ready_report_and_now(self):
        body = self.client_as('rpt-owner').get(f'{self.url()}?environment_id={self.e1}').get_data(as_text=True)
        self.assertIn(f'<option value="report:{self.r_ready}" selected>', body)
        self.assertIn('<option value="latest" selected>', body)
        self.assertIn(f'value="import:{self.run_a}"', body)
        # Another environment's report is not offered.
        self.assertNotIn(f'value="report:{self.r_e1b}"', body)

    def test_a_run_preselection_from_the_import_row(self):
        body = self.client_as('rpt-owner').get(
            f'{self.url()}?environment_id={self.e1}&baseline=import:{self.run_a}').get_data(as_text=True)
        self.assertIn(f'<option value="import:{self.run_a}" selected>', body)


    def test_a_run_option_says_inventory_only_for_a_bom_and_keeps_other_statuses(self):
        """CIH-01-F2: the option prints the same label as the project page: `ok` adds nothing, an `unknown` import
        with the parser's marker reads "inventory only", any other status as before."""
        def option(body, run_id):
            start = body.index(f'<option value="import:{run_id}"')
            return body[start:body.index('</option>', start)]
        url = f'{self.url()}?environment_id={self.e1}'
        body = self.client_as('rpt-owner').get(url).get_data(as_text=True)
        for run_id in (self.run_a, self.run_b):
            self.assertNotIn(' · ok', option(body, run_id))
            self.assertNotIn('inventory only', option(body, run_id))
        with self.app.app_context():
            from models import db
            from models.native import NativeTestImport
            a, b = db.session.get(NativeTestImport, self.run_a), db.session.get(NativeTestImport, self.run_b)
            a.status, a.scan_metadata = 'unknown', {'inventory_only': True}
            b.status = 'incomplete'
            db.session.commit()
        body = self.client_as('rpt-owner').get(url).get_data(as_text=True)
        self.assertTrue(option(body, self.run_a).endswith(' · inventory only'), option(body, self.run_a))
        self.assertTrue(option(body, self.run_b).endswith(' · incomplete'), option(body, self.run_b))
        with self.app.app_context():
            from models import db
            from models.native import NativeTestImport
            db.session.get(NativeTestImport, self.run_a).scan_metadata = None
            db.session.commit()
        body = self.client_as('rpt-owner').get(url).get_data(as_text=True)
        self.assertTrue(option(body, self.run_a).endswith(' · unknown'), option(body, self.run_a))


# -- list, page, entry points -----------------------------------------------------------------------------------

class DeltaPagesTest(_Base):

    def test_the_list_marks_a_comparison(self):
        delta_id = self.queued_delta()
        body = self.client_as('rpt-owner').get('/reports/scan/').get_data(as_text=True)
        self.assertEqual(body.count('data-scan-report-kind="delta"'), 1)
        row = body.split(f'data-scan-report-row="{delta_id}"', 1)[1].split('</tr>', 1)[0]
        self.assertIn('data-scan-report-kind="delta"', row)
        self.assertIn('Comparison', row)

    def test_the_page_names_both_points_and_generate_again_posts_them(self):
        delta_id = self.queued_delta(target=f'import:{self.run_b}')
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            row = db.session.get(NativeScanReport, delta_id)
            row.status, row.finished_at = 'failed', D(2026, 10, 9, 9, 0)
            ready_no = db.session.get(NativeScanReport, self.r_ready).report_no
            db.session.commit()
        owner = self.client_as('rpt-owner')
        body = owner.get(f'/reports/scan/{delta_id}/').get_data(as_text=True)
        self.assertIn('data-scan-delta-scope', body)
        baseline = body.split('data-scan-delta-point="baseline"', 1)[1].split('</dd>', 1)[0]
        target = body.split('data-scan-delta-point="target"', 1)[1].split('</dd>', 1)[0]
        self.assertIn(f'Report {ready_no} of', baseline)
        self.assertIn(f'href="/reports/scan/{self.r_ready}/"', baseline)
        self.assertIn(f'Scan run #{self.run_b} of', target)
        self.assertNotIn('Findings to include', body)          # the environment report's scope card
        form = body.split('data-scan-delta-regenerate', 1)[1].split('</form>', 1)[0]
        self.assertIn(f'name="baseline" value="report:{self.r_ready}"', form)
        self.assertIn(f'name="target" value="import:{self.run_b}"', form)
        self.assertIn('name="prepared_for" value="ACME"', form)
        self.assertIn(f'/reports/scan/project/{self.p1}/delta/new', body.split('data-scan-delta-regenerate', 1)[0]
                      .rsplit('<form', 1)[1])

        fields = dict(environment_id=str(self.e1), baseline=f'report:{self.r_ready}', target=f'import:{self.run_b}',
                      min_severity='', detail='1', language='en', classification='', prepared_for='ACME', title='')
        again = owner.post(self.url(), data=fields)
        self.assertEqual(again.status_code, 303)
        rows = self.delta_rows()
        self.assertEqual([(r[1], r[2], r[4], r[6], r[7]) for r in rows],
                         [(1, self.r_ready, self.run_b, f'report:{self.r_ready}', f'import:{self.run_b}'),
                          (2, self.r_ready, self.run_b, f'report:{self.r_ready}', f'import:{self.run_b}')])

    def test_a_deleted_baseline_reads_no_longer_exists_and_cannot_be_generated_again(self):
        delta_id = self.queued_delta()
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            db.session.delete(db.session.get(NativeScanReport, self.r_ready))
            db.session.commit()
            row = db.session.get(NativeScanReport, delta_id)
            self.assertIsNone(row.baseline_report_id)
            row.status, row.finished_at = 'failed', D(2026, 10, 9, 9, 0)
            db.session.commit()
        body = self.client_as('rpt-owner').get(f'/reports/scan/{delta_id}/').get_data(as_text=True)
        baseline = body.split('data-scan-delta-point="baseline"', 1)[1].split('</dd>', 1)[0]
        self.assertIn('No longer exists', baseline)
        self.assertNotIn('data-scan-delta-regenerate', body)

    def test_a_ready_environment_report_offers_compare_with_a_later_run(self):
        with self.app.test_request_context():
            from flask import url_for
            link = html.escape(url_for('reports.scan_report_delta_new', project_id=self.p1, environment_id=self.e1,
                                       baseline=f'report:{self.r_ready}'))
        body = self.client_as('rpt-owner').get(f'/reports/scan/{self.r_ready}/').get_data(as_text=True)
        self.assertIn(f'href="{link}"', body)
        self.assertIn('data-scan-delta-from-report', body)
        delta_id = self.queued_delta()
        self.assertNotIn('data-scan-delta-from-report',
                         self.client_as('rpt-owner').get(f'/reports/scan/{delta_id}/').get_data(as_text=True))

    def test_the_project_page_offers_compare_to_an_owner_only(self):
        with self.app.test_request_context():
            from flask import url_for
            card = html.escape(url_for('reports.scan_report_delta_new', project_id=self.p1))
            row = html.escape(url_for('reports.scan_report_delta_new', project_id=self.p1, environment_id=self.e1,
                                      baseline=f'import:{self.run_a}'))
        for uid, shown in (('rpt-owner', True), ('rpt-admin', True), ('rpt-maint', False), ('rpt-viewer', False)):
            with self.subTest(user=uid):
                response = self.client_as(uid).get(f'/project/{self.p1}')
                self.assertEqual(response.status_code, 200)
                body = response.get_data(as_text=True)
                self.assertEqual(f'href="{card}"' in body, shown)
                self.assertEqual(f'href="{row}"' in body, shown)

    def test_the_form_without_an_environment_asks_for_one(self):
        body = self.client_as('rpt-owner').get(self.url()).get_data(as_text=True)
        self.assertIn('name="environment_id"', body)
        self.assertIn('Select environment', body)
        self.assertNotIn('name="baseline"', body)


# -- e-mail, what's new, hint ------------------------------------------------------------------------------------

class DeltaMailAndNewsTest(_Base):

    def mail_for(self, report_id, ok):
        mail = CapturingMail()
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            from services import email_service
            settings = self.app.config['SETTINGS_SERVICE']
            settings.set('APP_MODE', 'production')
            settings.set('DASHBOARD_URL', 'https://dash.example.com')
            from services.branding_service import BrandingService
            BrandingService.invalidate_cache()
            report = db.session.get(NativeScanReport, report_id)
            with patch('services.email_service.get_mail_client', return_value=mail):
                self.assertIs(email_service.send_scan_report_ready(report, ok), True)
            report_no = report.report_no
            ready_no = db.session.get(NativeScanReport, self.r_ready).report_no
        self.assertEqual(len(mail.sent), 1)
        return mail.sent[0], report_no, ready_no

    def test_the_ready_and_failed_mail_say_comparison_and_name_both_points(self):
        delta_id = self.queued_delta(target=f'import:{self.run_b}')
        message, report_no, ready_no = self.mail_for(delta_id, True)
        self.assertIn(f'Comparison report ready: {report_no}', message.subject)
        self.assertIn(f'Comparison report {report_no} is ready', message.html)
        self.assertIn('Baseline', message.html)
        self.assertIn(f'Report {ready_no} of', message.html)
        self.assertIn(f'Scan run #{self.run_b} of', message.html)
        self.assertIn(f'https://dash.example.com/reports/scan/{delta_id}/', message.html)
        self.assertEqual(message.attachments, [])
        self.assertNotIn('SQL Injection', message.html)        # no finding content (K3)
        failed, _no, _ready = self.mail_for(delta_id, False)
        self.assertIn(f'Comparison report could not be generated: {report_no}', failed.subject)
        self.assertIn(f'Comparison report {report_no} could not be generated', failed.html)

    def test_an_environment_report_mail_is_unchanged(self):
        message, report_no, _ready = self.mail_for(self.r_ready, True)
        self.assertIn(f'Scan report ready: {report_no}', message.subject)
        self.assertNotIn('Comparison', message.html)
        self.assertNotIn('Baseline', message.html)

    def test_whats_new_has_the_comparison_entry_and_the_form_has_its_hint(self):
        from services import hints, whats_new
        endpoints = {rule.endpoint for rule in self.app.url_map.iter_rules()}
        sprite = open(os.path.join(self.app.root_path, 'static/icons/lucide.svg')).read()
        entries = [e for e in whats_new.ENTRIES if e.version == '0.8.6' and str(e.title) == 'Compare two scan reports']
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry.roles, ('admin', 'sec_admin', 'po', 'user'))
        self.assertIn(entry.link_endpoint, endpoints)
        self.assertIn(f'id="{entry.icon}"', sprite)
        delta_hints = [h for h in hints.HINTS if h.endpoint == 'reports.scan_report_delta_new']
        self.assertEqual([h.key for h in delta_hints], ['scan-delta-not-seen-is-not-fixed'])
        self.assertIn('reports.scan_report_delta_new', endpoints)


# -- the queue ---------------------------------------------------------------------------------------------------

class DeltaQueueTest(_Base):
    """The real sweep pieces: `process_report` with the real delta engine, template and xhtml2pdf. Only the mail
    transport is replaced."""

    def test_a_queued_comparison_goes_to_ready(self):
        delta_id = self.queued_delta()
        mail = CapturingMail()
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            from services import scan_report_jobs, scan_report_service
            settings = self.app.config['SETTINGS_SERVICE']
            settings.set('APP_MODE', 'production')
            settings.set('DASHBOARD_URL', 'https://dash.example.com')
            row = db.session.get(NativeScanReport, delta_id)
            self.assertIsNone(scan_report_jobs.previous_ready(db.session, row))
            with patch('services.email_service.get_mail_client', return_value=mail):
                outcome = scan_report_jobs.process_report(delta_id, scan_report_jobs.worker_identity(),
                                                          session=db.session)
            self.assertEqual(outcome, 'ready')
            row = db.session.get(NativeScanReport, delta_id, populate_existing=True)
            self.assertEqual((row.status, row.kind, row.error), ('ready', 'delta', None))
            self.assertTrue(bytes(row.pdf_data).startswith(b'%PDF'))
            self.assertEqual(hashlib.sha256(bytes(row.pdf_data)).hexdigest(), row.pdf_sha256)
            snapshot = scan_report_service.load_snapshot(row)
            self.assertEqual(snapshot['kind'], 'delta')
            self.assertEqual(scan_report_service.snapshot_hash(snapshot), row.snapshot_sha256)
            buckets = snapshot['buckets']
            self.assertEqual({name: len(ids) for name, ids in buckets.items() if ids},
                             {'new': 1, 'fixed': 1, 'ongoing': 1})
            self.assertEqual(snapshot['document']['report_no'], row.report_no)
        self.assertEqual([m.recipients for m in mail.sent], [['rpt-owner@example.com']])
        self.assertIn('Comparison report ready', mail.sent[0].subject)

    def test_a_comparison_whose_baseline_report_was_deleted_fails_for_good(self):
        delta_id = self.queued_delta()
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            from services import scan_report_jobs
            db.session.delete(db.session.get(NativeScanReport, self.r_ready))
            db.session.commit()
            with patch('services.email_service.get_mail_client', return_value=None):
                outcome = scan_report_jobs.process_report(delta_id, scan_report_jobs.worker_identity(),
                                                          session=db.session)
            self.assertEqual(outcome, 'failed')
            row = db.session.get(NativeScanReport, delta_id, populate_existing=True)
            self.assertEqual((row.status, row.attempts, row.pdf_sha256), ('failed', 1, None))
            self.assertEqual(row.error, 'The baseline of this comparison no longer exists.')
            self.assertEqual((row.error_i18n or {}).get('msgid'), 'The baseline of this comparison no longer exists.')

    def test_a_comparison_whose_target_run_was_deleted_fails_for_good(self):
        delta_id = self.queued_delta(target=f'import:{self.run_b}')
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport, NativeTestImport
            from services import scan_report_jobs
            db.session.delete(db.session.get(NativeTestImport, self.run_b))      # its observations cascade
            db.session.commit()
            with patch('services.email_service.get_mail_client', return_value=None):
                outcome = scan_report_jobs.process_report(delta_id, scan_report_jobs.worker_identity(),
                                                          session=db.session)
            self.assertEqual(outcome, 'failed')
            row = db.session.get(NativeScanReport, delta_id, populate_existing=True)
            self.assertEqual(row.status, 'failed')
            self.assertEqual(row.error, 'The chosen scan run does not belong to this environment.')

    def test_a_comparison_is_never_scheduled(self):
        with self.app.app_context():
            from models import db
            from models.dashboard import User
            from models.native import NativeEnvironment
            from services import scan_report_service as srs
            from services.scan_report_delta import resolve_delta_scope
            scope = resolve_delta_scope(db.session.get(NativeEnvironment, self.e1), f'report:{self.r_ready}')
            with self.assertRaises(srs.ScanReportError):
                srs.enqueue(scope, user=db.session.get(User, 'rpt-admin'), schedule=object())


if __name__ == '__main__':
    unittest.main()
