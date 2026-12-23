"""RPT-08 part 4: who may request and open a project or portfolio (Product) scan report, and the routes, pages, entry
points and e-mail sentence that go with it.

PostgreSQL (`pg_support`), the real app, real grants. The access matrix (K1 extended, `services/scan_report_access`):

* admin and sec_admin: everything;
* an `owner` grant on the portfolio, direct (`user`) or through a team (`po`): passes;
* `owner` of every project of the portfolio without a portfolio grant: passes;
* `owner` of only some of its projects: refused on the form, the POST, the detail, status, download, preview, the list
  and the verify page's names;
* a `po` with only a `maintainer` grant on the portfolio, and a user with no grant: refused everywhere;
* a stored portfolio report is decided on the projects its request froze (`scope_json`), not on today's portfolio;
* a project report follows RPT-01's K1 (the project's owners).

Also: an empty scope is an empty list without a query; POST queues `kind='portfolio'` with `scope_json`, audited as
the person, 303; Generate again; the pending limit; the e-mail scope sentence; the entry buttons only for those
allowed (asserted on the endpoint URL); What's new and the hint name real endpoints.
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

PDF = b'%PDF-1.4\n% RPT-08 route test\n%%EOF\n'

#: May request and open the portfolio report of portfolio P.
ALLOWED = ('r8r-admin', 'r8r-sec', 'r8r-pgrant', 'r8r-po-team', 'r8r-all')
#: May not: owner of only project A, a `po` who maintains the portfolio, a user without a grant.
DENIED = ('r8r-some', 'r8r-po-maint', 'r8r-none')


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

    def world(self, db):
        """Portfolio P with projects A (environments A-ci and A-pen) and B (environment B-ci); portfolio Q with project
        C. Environments are tied to their project by `product_id` only. Grants as in the module docstring. Reports:
        a ready portfolio report of P (frozen: A and B), a ready project report of A and a ready environment report
        of A-ci."""
        from models.dashboard import User
        from models.native import (NativeEnvironment, NativeProduct, NativeProductMember, NativeProductTeam,
                                   NativeProject, NativeProjectMember, NativeTeam, NativeTeamMember)
        s = db.session
        for uid, role in (('r8r-admin', 'admin'), ('r8r-sec', 'sec_admin'), ('r8r-pgrant', 'user'),
                          ('r8r-po-team', 'po'), ('r8r-all', 'user'), ('r8r-some', 'user'),
                          ('r8r-po-maint', 'po'), ('r8r-none', 'user')):
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            user.locale = 'en'
            s.add(user)
        p, q = NativeProduct(name='r8r-portfolio-p'), NativeProduct(name='r8r-portfolio-q')
        s.add_all([p, q])
        s.flush()
        a = NativeProject(name='r8r-project-a', prod_type_id=p.id)
        b = NativeProject(name='r8r-project-b', prod_type_id=p.id)
        c = NativeProject(name='r8r-project-c', prod_type_id=q.id)
        s.add_all([a, b, c])
        s.flush()
        a_ci = NativeEnvironment(name='A-ci', product_id=a.id, project_id=None, type='ci_cd')
        a_pen = NativeEnvironment(name='A-pen', product_id=a.id, project_id=None, type='pentest')
        b_ci = NativeEnvironment(name='B-ci', product_id=b.id, project_id=None, type='ci_cd')
        c_ci = NativeEnvironment(name='C-ci', product_id=c.id, project_id=None, type='ci_cd')
        s.add_all([a_ci, a_pen, b_ci, c_ci])
        team = NativeTeam(name='r8r-team')
        s.add(team)
        s.flush()
        s.add(NativeTeamMember(team_id=team.id, user_id='r8r-po-team'))
        s.add(NativeProductTeam(product_type_id=p.id, team_id=team.id, access_level='owner'))
        s.add(NativeProductMember(product_type_id=p.id, user_id='r8r-pgrant', access_level='owner'))
        s.add(NativeProductMember(product_type_id=p.id, user_id='r8r-po-maint', access_level='maintainer'))
        for project in (a, b):
            s.add(NativeProjectMember(product_id=project.id, user_id='r8r-all', access_level='owner'))
        s.add(NativeProjectMember(product_id=a.id, user_id='r8r-some', access_level='owner'))
        s.commit()
        self.p, self.q = p.id, q.id
        self.a, self.b, self.c = a.id, b.id, c.id
        self.a_ci, self.a_pen, self.b_ci, self.c_ci = a_ci.id, a_pen.id, b_ci.id, c_ci.id
        self.rp = self.report(db, kind='portfolio', product_type_id=p.id,
                              scope_json=self.frozen(p, [a, b], [a_ci.id, a_pen.id, b_ci.id]))
        self.ra = self.report(db, kind='project', project_id=a.id,
                              scope_json=self.frozen(a, [a], [a_ci.id, a_pen.id], kind='project'))
        self.re = self.report(db, kind='environment', project_id=a.id, environment_id=a_ci.id)

    @staticmethod
    def frozen(root, projects, environment_ids, kind='portfolio'):
        return {'kind': kind, 'root': {'id': root.id, 'name': root.name},
                'project_ids': [pr.id for pr in projects],
                'projects': [{'id': pr.id, 'name': pr.name} for pr in projects],
                'environment_ids': list(environment_ids), 'environment_type': 'all', 'excluded': []}

    def report(self, db, status='ready', requester='r8r-admin', **fields):
        from models.native import NativeScanReport
        row = NativeScanReport(report_no=NativeScanReport.next_report_no(db.session), revision=1, language='en',
                               options={'run': 'latest', 'states': ['open'], 'min_severity': 'Medium',
                                        'detail': False, 'environment_type': 'all'},
                               status=status, requested_by_id=requester, **fields)
        if status == 'ready':
            row.pdf_data, row.pdf_sha256, row.size_bytes = PDF, hashlib.sha256(PDF).hexdigest(), len(PDF)
            row.snapshot_sha256 = 'b' * 64
            row.generated_at = row.finished_at = dt.datetime(2026, 10, 8, 12, 0)
        db.session.add(row)
        db.session.commit()
        return row.id

    def client_as(self, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def form(self, **overrides):
        data = {'environment_type': 'all', 'run': 'latest', 'states': ['open', 'fixed'], 'min_severity': 'Medium',
                'language': 'en', 'classification': '', 'prepared_for': 'ACME', 'title': ''}
        data.update(overrides)
        return data

    def portfolio_url(self, portfolio_id=None):
        return f'/reports/scan/portfolio/{portfolio_id or self.p}/new'

    def project_url(self, project_id=None):
        return f'/reports/scan/project/{project_id or self.a}/summary/new'

    def count_reports(self):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            return db.session.query(NativeScanReport).count()

    def newest(self):
        from models import db
        from models.native import NativeScanReport
        return db.session.query(NativeScanReport).order_by(NativeScanReport.id.desc()).first()

    def audits(self, action):
        with self.app.app_context():
            from models import db
            from models.dashboard import AuditLog
            return [(a.actor_type, a.user_id, a.target_type, a.target_id, a.detail)
                    for a in db.session.query(AuditLog).filter(AuditLog.action == action).order_by(AuditLog.id)]

    def user(self, uid):
        from models import db
        from models.dashboard import User
        return db.session.get(User, uid)

    def assertDenied(self, response):
        from urllib.parse import urlparse
        self.assertEqual(response.status_code, 302, response.status_code)
        self.assertEqual(urlparse(response.headers['Location']).path, '/', response.headers['Location'])

    def assertHidden(self, response):
        """Review 088: a report or schedule the caller may not open answers exactly as a missing one, 404."""
        self.assertEqual(response.status_code, 404, response.status_code)


# -- the access matrix ------------------------------------------------------------------------------------------

class PortfolioAccessTest(_Base):

    def test_the_allowed_reach_every_endpoint(self):
        for uid in ALLOWED:
            with self.subTest(user=uid):
                client = self.client_as(uid)
                self.assertEqual(client.get(self.portfolio_url()).status_code, 200)
                posted = client.post(self.portfolio_url(), data=self.form())
                self.assertEqual(posted.status_code, 303, posted.get_data(as_text=True)[:400])
                self.assertEqual(client.get(f'/reports/scan/{self.rp}/').status_code, 200)
                self.assertEqual(client.get(f'/reports/scan/{self.rp}/status').status_code, 200)
                self.assertEqual(client.get(f'/reports/scan/{self.rp}/download').status_code, 200)
                self.assertEqual(client.get(f'/reports/scan/{self.rp}/preview').status_code, 200)

    def test_the_denied_reach_none(self):
        before = self.count_reports()
        for uid in DENIED:
            with self.subTest(user=uid):
                client = self.client_as(uid)
                self.assertDenied(client.get(self.portfolio_url()))
                self.assertDenied(client.post(self.portfolio_url(), data=self.form()))
                for suffix in ('/', '/status', '/download', '/preview'):
                    self.assertHidden(client.get(f'/reports/scan/{self.rp}{suffix}'))
        self.assertEqual(self.count_reports(), before)
        self.assertEqual(self.audits('scan_report_downloaded'), [])
        self.assertEqual(self.audits('scan_report_requested'), [])

    def test_an_owner_of_one_portfolio_reaches_nothing_of_another(self):
        client = self.client_as('r8r-pgrant')
        self.assertDenied(client.get(self.portfolio_url(self.q)))
        self.assertDenied(client.post(self.portfolio_url(self.q), data=self.form()))

    def test_an_unknown_portfolio_is_refused_for_a_user_and_404_for_admin(self):
        self.assertDenied(self.client_as('r8r-pgrant').get(self.portfolio_url(999999)))
        self.assertEqual(self.client_as('r8r-admin').get(self.portfolio_url(999999)).status_code, 404)

    def test_the_service_rule(self):
        from services import scan_report_access as acc
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            report = db.session.get(NativeScanReport, self.rp)
            for uid, expected in (('r8r-admin', True), ('r8r-sec', True), ('r8r-pgrant', True),
                                  ('r8r-po-team', True), ('r8r-all', True), ('r8r-some', False),
                                  ('r8r-po-maint', False), ('r8r-none', False)):
                with self.subTest(user=uid):
                    user = self.user(uid)
                    self.assertEqual(acc.may_request_portfolio(user, self.p), expected)
                    self.assertEqual(acc.may_open_report(user, report), expected)
            self.assertEqual(acc.owned_portfolio_ids(self.user('r8r-po-team')), [self.p])
            self.assertEqual(acc.owned_portfolio_ids(self.user('r8r-po-maint')), [])
            self.assertIsNone(acc.owned_portfolio_ids(self.user('r8r-sec')))
            self.assertFalse(acc.may_request_portfolio(self.user('r8r-all'), self.p, []))      # no project: no

    def test_a_stored_report_is_decided_on_its_frozen_projects(self):
        """r8r-all owns A and B. A project added to P since (no grant) closes the form, not the stored report; a
        report whose frozen scope names a project they do not own, or none at all, stays closed."""
        with self.app.app_context():
            from models import db
            from models.native import NativeProject
            db.session.add(NativeProject(name='r8r-project-new', prod_type_id=self.p))
            db.session.commit()
            only_c = self.report(db, kind='portfolio', product_type_id=self.p,
                                 scope_json={'project_ids': [self.a, self.c]})
            unreadable = self.report(db, kind='portfolio', product_type_id=self.p, scope_json={'project_ids': 'x'})
            empty = self.report(db, kind='portfolio', product_type_id=self.p, scope_json=None)
            rootless = self.report(db, kind='portfolio', product_type_id=None,
                                   scope_json={'project_ids': [self.a, self.b]})
        client = self.client_as('r8r-all')
        self.assertDenied(client.get(self.portfolio_url()))
        page = client.get(f'/reports/scan/{self.rp}/')
        self.assertEqual(page.status_code, 200)
        self.assertNotIn('data-scan-report-regenerate', page.get_data(as_text=True))   # may not ask for P now
        for report_id in (only_c, unreadable, empty, rootless):
            with self.subTest(report=report_id):
                self.assertHidden(client.get(f'/reports/scan/{report_id}/'))
        # A portfolio grant decides on the portfolio, whatever the frozen list says.
        self.assertEqual(self.client_as('r8r-pgrant').get(f'/reports/scan/{only_c}/').status_code, 200)
        self.assertHidden(self.client_as('r8r-pgrant').get(f'/reports/scan/{rootless}/'))
        self.assertEqual(self.client_as('r8r-sec').get(f'/reports/scan/{rootless}/').status_code, 200)

    def test_a_project_report_follows_the_projects_k1(self):
        for uid, allowed in (('r8r-some', True), ('r8r-all', True), ('r8r-pgrant', True), ('r8r-admin', True),
                             ('r8r-po-maint', False), ('r8r-none', False)):
            with self.subTest(user=uid):
                client = self.client_as(uid)
                form = client.get(self.project_url())
                reports = (client.get(f'/reports/scan/{self.ra}/'), client.get(f'/reports/scan/{self.ra}/download'))
                if allowed:
                    for response in (form,) + reports:
                        self.assertEqual(response.status_code, 200)
                else:
                    self.assertDenied(form)
                    for response in reports:
                        self.assertHidden(response)          # review 088: as a missing report
        self.assertDenied(self.client_as('r8r-some').get(self.project_url(self.b)))

    def test_the_capability_follows_the_rule(self):
        from services.action_capability_service import ActionCapabilityService
        with self.app.app_context():
            from models import db
            for uid in ALLOWED + DENIED:
                with self.subTest(user=uid):
                    decision = ActionCapabilityService.can_product_scan_report(db.session, self.user(uid), self.p)
                    self.assertEqual(bool(decision), uid in ALLOWED)


# -- the list and the verify page --------------------------------------------------------------------------------

class PortfolioListTest(_Base):

    def listed(self, uid):
        body = self.client_as(uid).get('/reports/scan/').get_data(as_text=True)
        return {rid for rid in (self.rp, self.ra, self.re) if f'data-scan-report-row="{rid}"' in body}

    def test_each_person_sees_what_they_may_open(self):
        everything = {self.rp, self.ra, self.re}
        self.assertEqual(self.listed('r8r-admin'), everything)
        self.assertEqual(self.listed('r8r-sec'), everything)
        self.assertEqual(self.listed('r8r-pgrant'), everything)
        self.assertEqual(self.listed('r8r-po-team'), everything)
        self.assertEqual(self.listed('r8r-all'), everything)
        self.assertEqual(self.listed('r8r-some'), {self.ra, self.re})
        self.assertEqual(self.listed('r8r-po-maint'), set())
        self.assertEqual(self.listed('r8r-none'), set())
        self.assertIn('You own no project.', self.client_as('r8r-none').get('/reports/scan/').get_data(as_text=True))

    def test_the_list_names_the_kind_and_the_frozen_scope(self):
        body = self.client_as('r8r-all').get('/reports/scan/').get_data(as_text=True)
        self.assertIn('data-scan-report-kind="portfolio"', body)
        self.assertIn('data-scan-report-kind="project"', body)
        self.assertIn('2 projects · 3 environments', body)
        self.assertIn(f'href="/product/{self.p}"', body)

    def test_an_empty_scope_reads_nothing_and_none_is_everything(self):
        from routes.reports import _scan_report_rows
        from services.scan_report_access import ListScope, list_scope
        with self.app.app_context():
            from models import db
            scope = list_scope(self.user('r8r-none'))
            self.assertIsInstance(scope, ListScope)
            self.assertTrue(scope.empty)
            self.assertIsNone(list_scope(self.user('r8r-sec')))
            self.assertEqual(list_scope(self.user('r8r-some')), ListScope(project_ids=[self.a], report_ids=[]))
            self.assertEqual(list_scope(self.user('r8r-all')).report_ids, [self.rp])
            with patch.object(db.session, 'query', side_effect=AssertionError('an empty scope must not query')):
                self.assertEqual(_scan_report_rows(scope), ([], 0))
                self.assertEqual(_scan_report_rows([]), ([], 0))
            self.assertEqual(_scan_report_rows(None)[1], 3)

    def test_verify_names_the_product_only_to_someone_who_may_open_it(self):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            number = db.session.get(NativeScanReport, self.rp).report_no

        def verify(uid):
            response = self.client_as(uid).post('/reports/scan/verify', data={
                'report_no': number, 'sha256': hashlib.sha256(PDF).hexdigest()})
            self.assertEqual(response.status_code, 200)
            body = response.get_data(as_text=True)
            self.assertIn('data-status-band="scan-report-verify-match"', body)
            return body
        self.assertIn('Product report, product: r8r-portfolio-p.', verify('r8r-all'))
        self.assertIn('Product report, product: r8r-portfolio-p.', verify('r8r-po-team'))
        for uid in DENIED:
            with self.subTest(user=uid):
                body = verify(uid)
                self.assertNotIn('r8r-portfolio-p', body)
                self.assertNotIn('r8r-project-', body)


# -- request, detail, generate again ----------------------------------------------------------------------------

class PortfolioRequestTest(_Base):

    def test_the_portfolio_request_queues_freezes_audits_and_answers_303(self):
        response = self.client_as('r8r-all').post(self.portfolio_url(), data=self.form(environment_type='ci_cd'))
        self.assertEqual(response.status_code, 303)
        with self.app.app_context():
            row = self.newest()
            self.assertTrue(response.headers['Location'].endswith(f'/reports/scan/{row.id}/'))
            self.assertEqual((row.kind, row.status, row.product_type_id, row.project_id, row.environment_id),
                             ('portfolio', 'queued', self.p, None, None))
            self.assertEqual(row.requested_by_id, 'r8r-all')
            self.assertEqual(row.scope_json['project_ids'], [self.a, self.b])
            self.assertEqual(sorted(row.scope_json['environment_ids']), sorted([self.a_ci, self.b_ci]))
            self.assertEqual(row.options['environment_type'], 'ci_cd')
            self.assertEqual(row.prepared_for, 'ACME')
            self.assertEqual(row.revision, 2)          # the fixture's ready report of P is revision 1
            report_no = row.report_no
        (actor_type, user_id, target_type, target_id, detail), = self.audits('scan_report_requested')
        self.assertEqual((actor_type, user_id, target_type, target_id), ('human', 'r8r-all', 'product', str(self.p)))
        self.assertIn(report_no, detail)
        page = self.client_as('r8r-all').get(response.headers['Location']).get_data(as_text=True)
        self.assertIn(report_no, page)
        self.assertIn('data-scan-report-status-url=', page)

    def test_the_project_request_queues_a_project_report(self):
        response = self.client_as('r8r-some').post(self.project_url(), data=self.form())
        self.assertEqual(response.status_code, 303)
        with self.app.app_context():
            row = self.newest()
            self.assertEqual((row.kind, row.project_id, row.product_type_id, row.environment_id),
                             ('project', self.a, None, None))
            self.assertEqual(sorted(row.scope_json['environment_ids']), sorted([self.a_ci, self.a_pen]))
        (actor_type, user_id, target_type, target_id, _detail), = self.audits('scan_report_requested')
        self.assertEqual((actor_type, user_id, target_type, target_id), ('human', 'r8r-some', 'project', str(self.a)))

    def test_the_form_describes_the_scope(self):
        body = self.client_as('r8r-pgrant').get(self.portfolio_url()).get_data(as_text=True)
        self.assertIn('data-scan-summary-form="portfolio"', body)
        self.assertIn('2 projects · 3 environments', body)
        self.assertIn('name="environment_type"', body)
        self.assertIn('<option value="Medium" selected>', body)
        self.assertNotRegex(body, r'name="detail"[^>]*checked')
        body = self.client_as('r8r-some').get(self.project_url()).get_data(as_text=True)
        self.assertIn('data-scan-summary-form="project"', body)
        self.assertIn('2 environments', body)

    def test_a_refused_scope_keeps_the_form_and_writes_nothing(self):
        before = self.count_reports()
        client = self.client_as('r8r-pgrant')
        response = client.post(self.portfolio_url(), data=self.form(environment_type='bogus'))
        self.assertEqual(response.status_code, 400)
        body = response.get_data(as_text=True)
        self.assertIn('data-scan-report-error', body)
        self.assertIn('Unknown environment type: bogus.', body)
        self.assertIn('value="ACME"', body)
        response = client.post(self.portfolio_url(self.q), data=self.form())
        self.assertDenied(response)
        self.assertEqual(self.count_reports(), before)
        self.assertEqual(self.audits('scan_report_requested'), [])

    def test_the_pending_limit_applies(self):
        with self.app.app_context():
            from models import db
            for _ in range(3):
                self.report(db, status='queued', requester='r8r-pgrant', kind='project', project_id=self.a)
        before = self.count_reports()
        response = self.client_as('r8r-pgrant').post(self.portfolio_url(), data=self.form())
        self.assertEqual(response.status_code, 429)
        self.assertIn('data-scan-report-error', response.get_data(as_text=True))
        self.assertEqual(self.count_reports(), before)

    def test_the_request_shares_the_rate_limit(self):
        client = self.client_as('r8r-admin')
        codes = [client.post(self.portfolio_url(999999), data=self.form()).status_code for _ in range(3)]
        self.assertEqual(codes, [404, 404, 404])
        self.assertEqual(client.post(self.project_url(999999), data=self.form()).status_code, 429)

    def test_the_detail_page_shows_the_kind_and_the_frozen_scope(self):
        body = self.client_as('r8r-all').get(f'/reports/scan/{self.rp}/').get_data(as_text=True)
        self.assertIn('data-scan-report-kind="portfolio"', body)
        self.assertIn('data-scan-report-scope', body)
        self.assertIn('r8r-project-a', body)
        self.assertIn('A-ci, A-pen', body)
        self.assertIn('B-ci', body)
        self.assertIn(f'href="/product/{self.p}"', body)

    def test_generate_again_posts_the_same_choices_to_the_root(self):
        client = self.client_as('r8r-po-team')
        body = client.get(f'/reports/scan/{self.rp}/').get_data(as_text=True)
        self.assertIn('data-scan-report-regenerate="portfolio"', body)
        self.assertIn(f'action="{self.portfolio_url()}"', body)
        self.assertIn('<input type="hidden" name="environment_type" value="all">', body)
        self.assertIn('<input type="hidden" name="min_severity" value="Medium">', body)
        self.assertNotIn('name="environment_id"', body)
        response = client.post(self.portfolio_url(), data={
            'environment_type': 'all', 'run': 'latest', 'states': ['open'], 'min_severity': 'Medium',
            'language': 'en', 'classification': '', 'prepared_for': '', 'title': ''})
        self.assertEqual(response.status_code, 303)
        with self.app.app_context():
            row = self.newest()
            self.assertEqual((row.kind, row.revision, row.options['states']), ('portfolio', 2, ['open']))
        project_page = self.client_as('r8r-some').get(f'/reports/scan/{self.ra}/').get_data(as_text=True)
        self.assertIn('data-scan-report-regenerate="project"', project_page)
        self.assertIn(f'action="{self.project_url()}"', project_page)


# -- e-mail ------------------------------------------------------------------------------------------------------

class PortfolioMailTest(_Base):

    def test_the_ready_mail_says_which_kind_and_how_much_never_what(self):
        sent = []
        with self.app.app_context():
            settings = self.app.config['SETTINGS_SERVICE']
            settings.set('APP_MODE', 'production')
            settings.set('DASHBOARD_URL', 'https://dash.example.com')
            from services.branding_service import BrandingService
            BrandingService.invalidate_cache()
            from models import db
            from models.native import NativeScanReport
            from services import email_service
            class CapturingMail:
                def send(self, message):
                    sent.append(message)

            with patch('services.email_service.get_mail_client', return_value=CapturingMail()):
                self.assertTrue(email_service.send_scan_report_ready(db.session.get(NativeScanReport, self.rp), True))
                self.assertTrue(email_service.send_scan_report_ready(db.session.get(NativeScanReport, self.ra), False))
        portfolio_mail, project_mail = sent
        self.assertIn('Product report: every environment of r8r-portfolio-p. Projects: 2, environments: 3.',
                      html.unescape(portfolio_mail.html))
        self.assertNotIn('Scanner', portfolio_mail.html)
        self.assertIn('Project report: every environment of r8r-portfolio-p › r8r-project-a. Environments: 2.',
                      html.unescape(project_mail.html))
        self.assertIn(f'https://dash.example.com/reports/scan/{self.rp}/', portfolio_mail.html)
        self.assertEqual(portfolio_mail.attachments, [])
        self.assertNotIn('A-ci', portfolio_mail.html)


# -- entry points, What's new, hint ----------------------------------------------------------------------------

class PortfolioEntryPointTest(_Base):

    def test_the_product_page_offers_the_report_only_to_the_allowed(self):
        link = f'href="{self.portfolio_url()}"'
        for uid in ALLOWED + DENIED:
            with self.subTest(user=uid):
                response = self.client_as(uid).get(f'/product/{self.p}')
                self.assertEqual(response.status_code, 200)
                self.assertEqual(link in response.get_data(as_text=True), uid in ALLOWED)

    def test_the_project_page_offers_the_project_report_to_its_owners(self):
        link = f'href="{self.project_url()}"'
        for uid, shown in (('r8r-some', True), ('r8r-admin', True), ('r8r-po-maint', False), ('r8r-none', False)):
            with self.subTest(user=uid):
                response = self.client_as(uid).get(f'/project/{self.a}')
                self.assertEqual(response.status_code, 200)
                self.assertEqual(link in response.get_data(as_text=True), shown)

    def test_whats_new_and_the_hint_name_real_endpoints(self):
        from flask_babel import force_locale
        from services import hints, whats_new
        endpoints = {rule.endpoint for rule in self.app.url_map.iter_rules()}
        with self.app.test_request_context(), force_locale('en'):
            entries = [e for e in whats_new.ENTRIES if str(e.title) == 'One report for a whole project or product']
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].version, '0.8.6')
        self.assertIn(entries[0].link_endpoint, endpoints)
        self.assertEqual(set(entries[0].roles), {'admin', 'sec_admin', 'po', 'user'})
        hint, = [h for h in hints.HINTS if h.key == 'scan-report-product-ranking']
        self.assertEqual(hint.endpoint, 'reports.scan_portfolio_report_new')
        self.assertIn(hint.endpoint, endpoints)
        # The total number of hints is pinned in tests/test_wn_06_hints.py, not here.


if __name__ == '__main__':
    unittest.main()
