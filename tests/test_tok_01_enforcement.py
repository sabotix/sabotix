"""TOK-01 part 1: the scan family, imports and the gate answer only for a token's projects.

- Trigger, job detail, logs and readiness (K3): a project or portfolio row opens the project; outside it the answer
  is the missing resource's 404, byte for byte (K7). A scanning scope on a token with no row at all is a 403 that
  says why (K2 recommendation).
- Import v2/v3 and preflight: a project outside the token's rows is refused with one 403 whether it exists or not
  (import has no "not found" answer to reuse; one answer for both keeps K7's point: nothing leaks). A new project
  needs a row for its portfolio, and a refused import writes nothing.
- Gate: the unknown project's 404 (K7).
- An all-projects token reads, imports and gates everywhere as before; the shared API_KEY is unchanged (K6 open).

Review fixes (2026-09-30):
- The shared API_KEY is told apart by type, not by a `legacy-` name: a real token called "legacy-ci" keeps its rows.
- v2 import and reimport move an existing project to the portfolio they are sent with; a move needs the token's
  grant on the destination too (a 403 that says so). v3 never moves a project and keeps its own 409.
- A move also needs a grant on the portfolio the project is leaving (access review, 2026-10-18); a project in no
  portfolio has nothing to leave, so the destination alone decides.
- A scan job with no project is read by an all-projects token (as the shared key), never by a row token.
"""
import io
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.native import NativeEnvironment, NativeProduct, NativeProject
from services.api_token_service import generate_api_token
from tests.manual_scan_test_utils import TRIVY_REPORT, FakeK8sTransport, ManualScanTestBase

NO_SCAN_SCOPE = 'Token has no project scope for scanning; an administrator must assign projects to it.'
NOT_SCOPED = 'Token is not scoped to this project.'
NOT_MOVABLE = 'Token may import into this project but not move it to that portfolio (product_type_name).'
NOT_MOVABLE_OUT = ('Token may import into this project but is not scoped to the portfolio it is in now, '
                   'so it cannot move it out of that portfolio.')
LEGACY_NO_SCAN = 'The shared API key cannot start scans or read scan logs; create a scoped API token.'
SHARED_KEY = 'shared-legacy-key-0123456789'
REPORT = TRIVY_REPORT if isinstance(TRIVY_REPORT, bytes) else TRIVY_REPORT.encode()
V2_IMPORTS = ('/api/v2/import-scan/', '/api/v2/reimport-scan/')


class ScopeEnforcementTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.sibling = NativeProject(name='demo-gateway', prod_type_id=self.portfolio.id)
        self.other_portfolio = NativeProduct(name='OtherPortfolio')
        db.session.add_all([self.sibling, self.other_portfolio])
        db.session.flush()
        self.other = NativeProject(name='other-service', prod_type_id=self.other_portfolio.id)
        db.session.add(self.other)
        db.session.flush()
        self.sibling_env = NativeEnvironment(name='Tag Release', product_id=self.sibling.id,
                                             source_code_management_uri='https://gitlab.example.com/secops/gateway')
        self.other_env = NativeEnvironment(name='Tag Release', product_id=self.other.id,
                                           source_code_management_uri='https://gitlab.example.com/other/service')
        db.session.add_all([self.sibling_env, self.other_env])
        db.session.commit()

    def _token(self, scopes, **scope):
        _, raw = generate_api_token(f'tok-{scopes}-{sorted(scope)}', scopes=scopes, **scope)
        db.session.commit()
        return raw

    def _named(self, name, scopes, **scope):
        _, raw = generate_api_token(name, scopes=scopes, **scope)
        db.session.commit()
        return raw

    def _fresh(self):
        from flask import g
        for key in ('api_token', 'api_client', '_login_user', 'upload_rejection_token'):
            g.pop(key, None)

    def _trigger(self, raw, environment_id):
        self._fresh()
        return self.client.post('/api/v2/manual-scans/', data=json.dumps({'environment_id': environment_id,
                                                                         'ref': 'main'}),
                                content_type='application/json', headers={'Authorization': f'Token {raw}'})

    def _get(self, raw, url):
        self._fresh()
        return self.client.get(url, headers={'Authorization': f'Token {raw}'})

    # -- trigger ------------------------------------------------------------------------------------------------------

    def test_a_project_row_opens_its_environments_only(self):
        raw = self._token('scan', project_ids=[self.project.id])
        self.assertEqual(self._trigger(raw, self.environment.id).status_code, 201)
        outside = self._trigger(raw, self.other_env.id)
        missing = self._trigger(raw, 999999)
        self.assertEqual(outside.status_code, 404)
        self.assertEqual(outside.get_json(), {'detail': f'Environment {self.other_env.id} not found.'})
        self.assertEqual(missing.get_json(), {'detail': 'Environment 999999 not found.'})

    def test_a_portfolio_row_opens_every_project_in_it(self):
        raw = self._token('scan', portfolio_ids=[self.portfolio.id])
        self.assertEqual(self._trigger(raw, self.sibling_env.id).status_code, 201)
        self.assertEqual(self._trigger(raw, self.other_env.id).status_code, 404)

    def test_a_scanning_token_without_rows_is_told_why(self):
        for scope in ({}, {'all_projects': True}):
            with self.subTest(scope=scope):
                response = self._trigger(self._token('scan', **scope), self.environment.id)
                self.assertEqual((response.status_code, response.get_json()), (403, {'detail': NO_SCAN_SCOPE}))

    # -- detail, logs, readiness -----------------------------------------------------------------------------------------

    def _job_in(self, environment):
        return self.enqueue(environment=environment)

    def test_detail_follows_the_scope(self):
        job, other_job = self._job_in(self.environment), self._job_in(self.other_env)
        scoped = self._token('read', project_ids=[self.project.id])
        self.assertEqual(self._get(scoped, f'/api/v2/manual-scans/{job.id}/').status_code, 200)
        outside = self._get(scoped, f'/api/v2/manual-scans/{other_job.id}/')
        self.assertEqual((outside.status_code, outside.get_json()),
                         (404, {'detail': f'Manual scan job {other_job.id} not found.'}))
        everywhere = self._token('read', all_projects=True)
        self.assertEqual(self._get(everywhere, f'/api/v2/manual-scans/{other_job.id}/').status_code, 200)

    def test_logs_follow_the_scope(self):
        other_job = self._job_in(self.other_env)
        scoped = self._token('scan_logs', project_ids=[self.project.id])
        outside = self._get(scoped, f'/api/v2/manual-scans/{other_job.id}/logs/')
        self.assertEqual((outside.status_code, outside.get_json()),
                         (404, {'detail': f'Manual scan job {other_job.id} not found.'}))
        unscoped = self._get(self._token('scan_logs', all_projects=True), f'/api/v2/manual-scans/{other_job.id}/logs/')
        self.assertEqual((unscoped.status_code, unscoped.get_json()), (403, {'detail': NO_SCAN_SCOPE}))

    def test_readiness_follows_the_scope(self):
        scoped = self._token('scan', project_ids=[self.project.id])
        self.assertEqual(self._get(scoped, f'/api/v2/scans/readiness/?environment_id={self.environment.id}')
                         .status_code, 200)
        outside = self._get(scoped, f'/api/v2/scans/readiness/?environment_id={self.other_env.id}')
        missing = self._get(scoped, '/api/v2/scans/readiness/?environment_id=999999')
        self.assertEqual((outside.status_code, outside.get_data()), (missing.status_code, missing.get_data()))
        self.assertEqual(outside.status_code, 404)

    # -- imports ------------------------------------------------------------------------------------------------------

    def _v3(self, raw, project_name, portfolio_name, url='/api/v3/import-scan/'):
        self._fresh()
        data = {'product_name': portfolio_name, 'project_name': project_name, 'environment': 'Tag Release',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy Scan', 'service': 'svc',
                'close_old_findings': 'false', 'file': (io.BytesIO(REPORT), 'trivy.json')}
        return self.client.post(url, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {raw}'})

    def _v2(self, raw, project_name, portfolio_name, url='/api/v2/import-scan/'):
        """A v2 import (or reimport, by `url`); `portfolio_name=None` leaves product_type_name out."""
        self._fresh()
        data = {'product_name': project_name, 'engagement_name': 'Tag Release',
                'scan_type': 'Trivy Scan', 'close_old_findings': 'false', 'file': (io.BytesIO(REPORT), 'trivy.json')}
        if portfolio_name is not None:
            data['product_type_name'] = portfolio_name
        return self.client.post(url, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {raw}'})

    def _portfolio_of(self, project_name):
        db.session.expire_all()
        project = db.session.query(NativeProject).filter_by(name=project_name).one()
        return db.session.get(NativeProduct, project.prod_type_id).name if project.prod_type_id else None

    def test_an_import_outside_the_scope_is_refused_the_same_way_whether_the_project_exists(self):
        raw = self._token('import', project_ids=[self.project.id])
        self.assertIn(self._v3(raw, 'demo-service', 'DemoPortfolio').status_code, (200, 201))
        existing = self._v3(raw, 'other-service', 'OtherPortfolio')
        new = self._v3(raw, 'brand-new-service', 'OtherPortfolio')
        self.assertEqual((existing.status_code, existing.get_json()), (403, {'detail': NOT_SCOPED}))
        self.assertEqual((new.status_code, new.get_json()), (403, {'detail': NOT_SCOPED}))
        self.assertIsNone(db.session.query(NativeProject).filter_by(name='brand-new-service').first())
        v2 = self._v2(raw, 'other-service', 'OtherPortfolio')
        self.assertEqual((v2.status_code, v2.get_json()), (403, {'detail': NOT_SCOPED}))
        preflight = self._v3(raw, 'other-service', 'OtherPortfolio', url='/api/v3/import-scan/preflight/')
        self.assertEqual((preflight.status_code, preflight.get_json()), (403, {'detail': NOT_SCOPED}))

    def test_a_portfolio_row_may_open_a_new_project(self):
        raw = self._token('import', portfolio_ids=[self.portfolio.id])
        self.assertIn(self._v3(raw, 'demo-newcomer', 'DemoPortfolio').status_code, (200, 201))
        self.assertIsNotNone(db.session.query(NativeProject).filter_by(name='demo-newcomer').first())
        only_project = self._token('import', project_ids=[self.project.id])
        refused = self._v3(only_project, 'demo-other-newcomer', 'DemoPortfolio')
        self.assertEqual(refused.status_code, 403)
        self.assertIsNone(db.session.query(NativeProject).filter_by(name='demo-other-newcomer').first())

    def test_an_all_projects_token_imports_anywhere(self):
        raw = self._token('import', all_projects=True)
        self.assertIn(self._v3(raw, 'other-service', 'OtherPortfolio').status_code, (200, 201))
        self.assertIn(self._v2(raw, 'other-service', 'OtherPortfolio').status_code, (200, 201))

    # -- gate ---------------------------------------------------------------------------------------------------------

    def test_the_gate_answers_outside_the_scope_like_an_unknown_project(self):
        raw = self._token('gate', project_ids=[self.project.id])
        self.assertEqual(self._get(raw, f'/api/v2/gate/?product_id={self.project.id}').status_code, 200)
        outside = self._get(raw, f'/api/v2/gate/?product_id={self.other.id}')
        self.assertEqual(outside.status_code, 404)
        self.assertEqual(outside.get_json(), {'passed': False, 'detail': f'product_id {self.other.id} does not exist.',
                                              'reason': 'unknown_project'})
        everywhere = self._token('gate', all_projects=True)
        self.assertEqual(self._get(everywhere, f'/api/v2/gate/?product_id={self.other.id}').status_code, 200)

    # -- the shared key (K6, user decision 2026-09-30) ------------------------------------------------------------

    def test_the_shared_api_key_cannot_scan_but_still_imports_and_gates(self):
        key = 'shared-legacy-key-0123456789'
        self.app.config['SETTINGS_SERVICE'].set('API_KEY', key)
        job = self._job_in(self.other_env)
        for response in (self._trigger(key, self.other_env.id),
                         self._get(key, f'/api/v2/manual-scans/{job.id}/logs/'),
                         self._get(key, f'/api/v2/scans/readiness/?environment_id={self.other_env.id}')):
            self.assertEqual((response.status_code, response.get_json()), (403, {'detail': LEGACY_NO_SCAN}))
        self.assertEqual(self._get(key, f'/api/v2/manual-scans/{job.id}/').status_code, 200)     # read
        self.assertIn(self._v3(key, 'other-service', 'OtherPortfolio').status_code, (200, 201))    # import
        self.assertEqual(self._get(key, f'/api/v2/gate/?product_id={self.other.id}').status_code, 200)  # gate

    # -- review fix 1: the shared key is a type, not a name ---------------------------------------------------------

    def test_a_token_named_legacy_keeps_its_project_rows(self):
        """A real token an admin calls "legacy-ci" used to pass for the shared API_KEY (`name.startswith('legacy-')`):
        every project for read, import and gate, and the shared key's refusal for scanning."""
        raw = self._named('legacy-ci', 'read,import,gate,scan', project_ids=[self.project.id])
        triggered = self._trigger(raw, self.environment.id)
        self.assertEqual(triggered.status_code, 201, triggered.get_json())
        other_job = self._job_in(self.other_env)
        self.assertEqual(self._get(raw, f'/api/v2/manual-scans/{triggered.get_json()["id"]}/').status_code, 200)
        outside = self._get(raw, f'/api/v2/manual-scans/{other_job.id}/')
        self.assertEqual((outside.status_code, outside.get_json()),
                         (404, {'detail': f'Manual scan job {other_job.id} not found.'}))
        self.assertEqual(self._get(raw, f'/api/v2/gate/?product_id={self.project.id}').status_code, 200)
        self.assertEqual(self._get(raw, f'/api/v2/gate/?product_id={self.other.id}').status_code, 404)
        for response in (self._v3(raw, 'other-service', 'OtherPortfolio'),
                         self._v2(raw, 'other-service', 'OtherPortfolio')):
            self.assertEqual((response.status_code, response.get_json()), (403, {'detail': NOT_SCOPED}))
        self.assertIn(self._v3(raw, 'demo-service', 'DemoPortfolio').status_code, (200, 201))

    # -- review fix 2: moving a project with a v2 import ------------------------------------------------------------

    def test_a_scoped_token_may_not_move_its_project_to_another_portfolio(self):
        for name, scope in (('by-project', {'project_ids': [self.project.id]}),
                            ('by-portfolio', {'portfolio_ids': [self.portfolio.id]})):
            raw = self._named(name, 'import', **scope)
            for url in V2_IMPORTS:
                for destination in ('OtherPortfolio', 'BrandNewPortfolio'):
                    with self.subTest(token=name, url=url, destination=destination):
                        response = self._v2(raw, 'demo-service', destination, url=url)
                        self.assertEqual((response.status_code, response.get_json()),
                                         (403, {'detail': NOT_MOVABLE}))
                        self.assertEqual(self._portfolio_of('demo-service'), 'DemoPortfolio')
        self.assertIsNone(db.session.query(NativeProduct).filter_by(name='BrandNewPortfolio').first())
        from models.dashboard import UploadRejection          # SCANS-10 names the refusal
        self.assertEqual({code for (code,) in db.session.query(UploadRejection.error_code).distinct()},
                         {'project_move'})

    def test_a_move_needs_a_grant_on_the_destination_too(self):
        raw = self._named('both-portfolios', 'import', portfolio_ids=[self.portfolio.id, self.other_portfolio.id])
        self.assertIn(self._v2(raw, 'demo-service', 'OtherPortfolio').status_code, (200, 201))
        self.assertEqual(self._portfolio_of('demo-service'), 'OtherPortfolio')
        back = self._v2(raw, 'demo-service', 'DemoPortfolio', url='/api/v2/reimport-scan/')
        self.assertIn(back.status_code, (200, 201))
        self.assertEqual(self._portfolio_of('demo-service'), 'DemoPortfolio')
        # A portfolio that does not exist yet is created by the move: only all projects (or the shared key) may.
        refused = self._v2(raw, 'demo-service', 'BrandNewPortfolio')
        self.assertEqual((refused.status_code, refused.get_json()), (403, {'detail': NOT_MOVABLE}))

    def test_a_token_covering_only_the_destination_may_not_pull_a_project_out(self):
        """Access review 2026-10-18: a row for the Project plus a row for the destination portfolio used to be enough to
        take the Project out of a portfolio the token does not cover."""
        from models.dashboard import UploadRejection
        from models.native import NativeFinding
        raw = self._named('dest-only', 'import', project_ids=[self.project.id], portfolio_ids=[self.other_portfolio.id])
        for url in V2_IMPORTS:
            with self.subTest(url=url):
                response = self._v2(raw, 'demo-service', 'OtherPortfolio', url=url)
                self.assertEqual((response.status_code, response.get_json()), (403, {'detail': NOT_MOVABLE_OUT}))
                self.assertEqual(self._portfolio_of('demo-service'), 'DemoPortfolio')
        # Nothing was written for the refused uploads.
        self.assertEqual(db.session.query(NativeFinding).count(), 0)
        self.assertEqual({code for (code,) in db.session.query(UploadRejection.error_code).distinct()},
                         {'project_move_out'})
        # Sent without a portfolio, or with the current one, it is no move and still works.
        for portfolio in (None, 'DemoPortfolio'):
            with self.subTest(portfolio=portfolio):
                self.assertIn(self._v2(raw, 'demo-service', portfolio).status_code, (200, 201))
                self.assertEqual(self._portfolio_of('demo-service'), 'DemoPortfolio')

    def test_a_token_covering_the_source_and_the_destination_may_move_the_project(self):
        raw = self._named('both-ends', 'import', project_ids=[self.project.id],
                          portfolio_ids=[self.portfolio.id, self.other_portfolio.id])
        self.assertIn(self._v2(raw, 'demo-service', 'OtherPortfolio').status_code, (200, 201))
        self.assertEqual(self._portfolio_of('demo-service'), 'OtherPortfolio')

    def test_a_project_in_no_portfolio_needs_the_destination_only(self):
        orphan = NativeProject(name='orphan-service', prod_type_id=None)
        loose = NativeProject(name='loose-service', prod_type_id=None)
        db.session.add_all([orphan, loose])
        db.session.commit()
        raw = self._named('orphan-dest', 'import', project_ids=[orphan.id], portfolio_ids=[self.other_portfolio.id])
        self.assertIn(self._v2(raw, 'orphan-service', 'OtherPortfolio').status_code, (200, 201))
        self.assertEqual(self._portfolio_of('orphan-service'), 'OtherPortfolio')
        # Without a row for the destination it is still refused, with the destination's own answer.
        project_only = self._named('orphan-project-only', 'import', project_ids=[loose.id])
        refused = self._v2(project_only, 'loose-service', 'OtherPortfolio')
        self.assertEqual((refused.status_code, refused.get_json()), (403, {'detail': NOT_MOVABLE}))
        self.assertIsNone(self._portfolio_of('loose-service'))

    def test_v3_is_not_asked_the_move_out_rule(self):
        raw = self._named('v3-dest-only', 'import', project_ids=[self.project.id],
                          portfolio_ids=[self.other_portfolio.id])
        response = self._v3(raw, 'demo-service', 'OtherPortfolio')
        self.assertEqual(response.status_code, 409, response.get_json())
        self.assertEqual(self._portfolio_of('demo-service'), 'DemoPortfolio')

    def test_an_all_projects_token_and_the_shared_key_still_move_projects(self):
        raw = self._named('everything', 'import', all_projects=True)
        self.assertIn(self._v2(raw, 'demo-service', 'OtherPortfolio').status_code, (200, 201))
        self.assertEqual(self._portfolio_of('demo-service'), 'OtherPortfolio')
        self.assertIn(self._v2(raw, 'demo-service', 'BrandNewPortfolio', url='/api/v2/reimport-scan/').status_code,
                      (200, 201))
        self.assertEqual(self._portfolio_of('demo-service'), 'BrandNewPortfolio')
        self.app.config['SETTINGS_SERVICE'].set('API_KEY', SHARED_KEY)
        self.assertIn(self._v2(SHARED_KEY, 'demo-service', 'DemoPortfolio').status_code, (200, 201))
        self.assertEqual(self._portfolio_of('demo-service'), 'DemoPortfolio')

    def test_an_import_without_a_portfolio_or_with_the_current_one_is_not_a_move(self):
        raw = self._named('one-project', 'import', project_ids=[self.project.id])
        for url in V2_IMPORTS:
            for portfolio in (None, 'DemoPortfolio'):
                with self.subTest(url=url, portfolio=portfolio):
                    self.assertIn(self._v2(raw, 'demo-service', portfolio, url=url).status_code, (200, 201))
                    self.assertEqual(self._portfolio_of('demo-service'), 'DemoPortfolio')

    def test_names_are_judged_as_the_v2_import_reads_them(self):
        """v2 matches names exactly as sent (ImportService._resolve_by_name): ' DemoPortfolio' is a new portfolio and
        'demo-service ' a new project. A check that trimmed them would let a space move a project into a new
        portfolio, or let a project row create a project."""
        by_portfolio = self._named('demo-portfolio', 'import', portfolio_ids=[self.portfolio.id])
        moved = self._v2(by_portfolio, 'demo-service', ' DemoPortfolio')
        self.assertEqual((moved.status_code, moved.get_json()), (403, {'detail': NOT_MOVABLE}))
        self.assertEqual(self._portfolio_of('demo-service'), 'DemoPortfolio')
        self.assertIsNone(db.session.query(NativeProduct).filter_by(name=' DemoPortfolio').first())
        by_project = self._named('demo-project', 'import', project_ids=[self.project.id])
        for portfolio in (None, 'DemoPortfolio'):
            with self.subTest(portfolio=portfolio):
                created = self._v2(by_project, 'demo-service ', portfolio)
                self.assertEqual((created.status_code, created.get_json()), (403, {'detail': NOT_SCOPED}))
        self.assertIsNone(db.session.query(NativeProject).filter_by(name='demo-service ').first())

    def test_v3_never_moves_a_project_and_keeps_its_own_answer(self):
        """v3 refuses a project that lives under another Product with 409 for every token
        (import_v3_service.resolve_target), so the move rule is not what answers there."""
        raw = self._named('v3-one-project', 'import', project_ids=[self.project.id])
        for url in ('/api/v3/import-scan/', '/api/v3/import-scan/preflight/'):
            with self.subTest(url=url):
                response = self._v3(raw, 'demo-service', 'OtherPortfolio', url=url)
                self.assertEqual(response.status_code, 409, response.get_json())
                self.assertEqual(self._portfolio_of('demo-service'), 'DemoPortfolio')

    # -- review fix 4: a resource with no project -------------------------------------------------------------------

    def test_a_job_without_a_project_is_read_by_an_all_projects_token_only(self):
        from models.manual_scan import ManualScanJob
        from tests.manual_scan_test_utils import TRIVY_SHA
        detached = NativeEnvironment(name='Detached', product_id=None)
        db.session.add(detached)
        db.session.flush()
        job = ManualScanJob(environment_id=detached.id, project_id=None, status=ManualScanJob.STATUS_QUEUED,
                            requested_by_id=self.maintainer.id, ref='main', commit_sha=TRIVY_SHA)
        db.session.add(job)
        db.session.commit()
        url = f'/api/v2/manual-scans/{job.id}/'
        self.assertEqual(self._get(self._named('all-read', 'read', all_projects=True), url).status_code, 200)
        self.app.config['SETTINGS_SERVICE'].set('API_KEY', SHARED_KEY)
        self.assertEqual(self._get(SHARED_KEY, url).status_code, 200)
        for name, scope in (('rows-project', {'project_ids': [self.project.id]}),
                            ('rows-portfolio', {'portfolio_ids': [self.portfolio.id]})):
            with self.subTest(token=name):
                response = self._get(self._named(name, 'read', **scope), url)
                self.assertEqual((response.status_code, response.get_json()),
                                 (404, {'detail': f'Manual scan job {job.id} not found.'}))
