"""TOK-01 part 2: the list endpoints return only the token's projects, and their counts match what they list.

v1's nine read endpoints and v2's list endpoints (products, projects/engagements, environments, tests, findings)
filter in the query by the token's projects; `/test_types/` is the install-wide catalog and stays whole. A portfolio
row covers projects created in it afterwards. An all-projects token and the shared API_KEY (K6: read/import/gate, every project) see what
they saw before. A single-object endpoint answers an outside project the way it answers a missing one (K7).
"""
import os
import unittest

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

LEGACY_KEY = 'tok01-list-legacy-key-0123456789'


class ListScopeTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'].clear()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        from models.native import NativeProduct
        self.portfolio = NativeProduct(name='contoso')
        self.other_portfolio = NativeProduct(name='driftwood')
        db.session.add_all([self.portfolio, self.other_portfolio])
        db.session.flush()
        self.project = self._project('contoso-engine', self.portfolio, active=2)
        self.sibling = self._project('contoso-gateway', self.portfolio, active=1)
        self.other = self._project('driftwood-api', self.other_portfolio, active=3)
        db.session.commit()
        self.app.config['SETTINGS_SERVICE'].set('API_KEY', LEGACY_KEY)

    def tearDown(self):
        self.app.config['CACHE'].clear()
        self.db.session.remove()
        self.ctx.pop()

    def _project(self, name, portfolio, active):
        """A project with one environment, one test, `active` open findings, one inconsistent finding (active and
        mitigated) and one orphaned risk-accepted finding."""
        from datetime import datetime
        from models.native import NativeEngagement, NativeEnvironment, NativeFinding, NativeProject, NativeTest
        db = self.db
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        engagement = NativeEngagement(name=f'{name}-eng', product_id=project.id)
        db.session.add(engagement)
        db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=project.id, project_id=engagement.id)
        db.session.add(env)
        db.session.flush()
        test = NativeTest(environment_id=env.id, title=f'{name} scan')
        db.session.add(test)
        db.session.flush()
        for i in range(active):
            db.session.add(NativeFinding(test_id=test.id, title=f'{name} open {i}', severity='High', active=True,
                                         false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False))
        db.session.add(NativeFinding(test_id=test.id, title=f'{name} inconsistent', severity='Low', active=True,
                                     mitigated=datetime(2026, 9, 1), false_p=False, duplicate=False,
                                     out_of_scope=False, risk_accepted=False))
        db.session.add(NativeFinding(test_id=test.id, title=f'{name} orphan RA', severity='Low', active=False,
                                     false_p=False, duplicate=False, out_of_scope=False, risk_accepted=True))
        db.session.flush()
        return project

    def _token(self, **scope):
        from services.api_token_service import generate_api_token
        import uuid
        _, raw = generate_api_token(f'list-{uuid.uuid4().hex[:8]}', scopes='read', **scope)
        return raw

    def _get(self, raw, url):
        from flask import g
        for key in ('api_token', 'api_client', '_login_user'):
            g.pop(key, None)
        response = self.app.test_client().get(url, headers={'Authorization': f'Token {raw}'})
        self.assertIn(response.status_code, (200, 404, 422), (url, response.status_code, response.get_data()))
        return response

    # -- v2 -----------------------------------------------------------------------------------------------------------

    V2_LISTS = ('/api/v2/products/', '/api/v2/projects/', '/api/v2/engagements/', '/api/v2/environments/',
                '/api/v2/tests/', '/api/v2/findings/')

    def _v2_names(self, raw, url):
        body = self._get(raw, url).get_json()
        self.assertEqual(body['count'], len(body['results']), url)
        return body

    def test_v2_lists_follow_a_project_row(self):
        from models.native import NativeEnvironment
        raw = self._token(project_ids=[self.project.id])
        self.assertEqual([r['id'] for r in self._v2_names(raw, '/api/v2/products/')['results']], [self.project.id])
        self.assertEqual({r['product_id'] for r in self._v2_names(raw, '/api/v2/projects/')['results']},
                         {self.project.id})
        env_ids = {e.id for e in self.db.session.query(NativeEnvironment).filter_by(product_id=self.project.id)}
        self.assertEqual({r['id'] for r in self._v2_names(raw, '/api/v2/environments/')['results']}, env_ids)
        self.assertEqual({r['environment_id'] for r in self._v2_names(raw, '/api/v2/tests/')['results']}, env_ids)
        findings = self._v2_names(raw, '/api/v2/findings/')
        self.assertEqual(findings['count'], 4)                       # 2 open + inconsistent + orphan RA
        self.assertTrue(all(r['title'].startswith('contoso-engine') for r in findings['results']))
        outside = self._v2_names(raw, f'/api/v2/findings/?product_id={self.other.id}')
        self.assertEqual({k: outside[k] for k in ('count', 'results')}, {'count': 0, 'results': []})   # PERF-3 adds paging keys

    def test_v2_lists_follow_a_portfolio_row_including_later_projects(self):
        raw = self._token(portfolio_ids=[self.portfolio.id])
        later = self._project('contoso-newcomer', self.portfolio, active=1)
        self.db.session.commit()
        names = {r['name'] for r in self._v2_names(raw, '/api/v2/products/')['results']}
        self.assertEqual(names, {'contoso-engine', 'contoso-gateway', 'contoso-newcomer'})
        self.assertEqual(self._v2_names(raw, '/api/v2/findings/')['count'], 4 + 3 + 3)
        self.assertIsNotNone(later)

    def test_v2_all_projects_and_the_shared_key_see_everything(self):
        for raw in (self._token(all_projects=True), LEGACY_KEY):
            with self.subTest(raw=raw[:8]):
                self.assertEqual(self._v2_names(raw, '/api/v2/products/')['count'], 3)
                self.assertEqual(self._v2_names(raw, '/api/v2/findings/')['count'], 4 + 3 + 5)

    def test_v2_test_types_is_the_catalog(self):
        scoped = self._v2_names(self._token(project_ids=[self.project.id]), '/api/v2/test_types/')
        everything = self._v2_names(self._token(all_projects=True), '/api/v2/test_types/')
        self.assertEqual(scoped, everything)

    def test_a_token_with_no_project_lists_nothing(self):
        from models import ApiToken
        token = ApiToken(name='nothing', token_hash='n' * 64, token_prefix='sec_live_no', scopes='read')
        self.db.session.add(token)
        self.db.session.commit()
        from services.api_token_service import hash_token
        token.token_hash = hash_token('sec_live_nothing_at_all_0123456789')
        self.db.session.commit()
        for url in self.V2_LISTS:
            with self.subTest(url=url):
                body = self._v2_names('sec_live_nothing_at_all_0123456789', url)
                self.assertEqual({k: body[k] for k in ('count', 'results')}, {'count': 0, 'results': []})

    # -- v1 -----------------------------------------------------------------------------------------------------------

    def test_v1_products_and_their_counts(self):
        raw = self._token(project_ids=[self.project.id])
        body = self._get(raw, '/api/v1/products').get_json()
        self.assertEqual((body['count'], [p['info']['id'] for p in body['products']]), (1, [self.project.id]))
        sla = self._get(raw, '/api/v1/products/sla/summary').get_json()
        self.assertEqual(sla['total_products'], 1)
        self.assertTrue(all(b['product_id'] == self.project.id for b in sla['breaches']))

    def test_v1_an_outside_product_reads_like_a_missing_one(self):
        raw = self._token(project_ids=[self.project.id])
        for path in ('/api/v1/products/{}', '/api/v1/products/{}/sla', '/api/v1/products/{}/findings'):
            with self.subTest(path=path):
                outside = self._get(raw, path.format(self.other.id))
                missing = self._get(raw, path.format(999999))
                self.assertEqual((outside.status_code, outside.get_json()), (missing.status_code, missing.get_json()))
        inside = self._get(raw, f'/api/v1/products/{self.project.id}/findings').get_json()
        self.assertEqual(inside['count'], len(inside['findings']))
        self.assertGreater(inside['count'], 0)

    def test_v1_metrics_summary_counts_only_the_tokens_projects(self):
        scoped = self._get(self._token(project_ids=[self.project.id]), '/api/v1/metrics/summary').get_json()
        everything = self._get(self._token(all_projects=True), '/api/v1/metrics/summary').get_json()
        products = self._get(self._token(project_ids=[self.project.id]), '/api/v1/products').get_json()['products']
        self.assertEqual(scoped['active'], sum(p['stats']['active'] for p in products))
        self.assertEqual(scoped['active'], 2)
        self.assertEqual(everything['active'], 2 + 1 + 3)

    def test_v1_metrics_summary_resolves_the_tokens_projects_once(self):
        """Review fix 6: the list and the finding summary each resolved the token's projects."""
        from unittest import mock
        from services import api_token_service
        raw = self._token(project_ids=[self.project.id])
        with mock.patch.object(api_token_service, 'allowed_project_ids',
                               wraps=api_token_service.allowed_project_ids) as resolved:
            body = self._get(raw, '/api/v1/metrics/summary').get_json()
        self.assertEqual(resolved.call_count, 1)
        self.assertEqual(body['active'], 2)

    def test_v1_detectors_list_and_count_only_the_tokens_projects(self):
        raw = self._token(portfolio_ids=[self.portfolio.id])
        for url, key in (('/api/v1/findings/orphaned-risk-accepted', 'orphaned_findings'),
                         ('/api/v1/findings/inconsistent-flags', 'inconsistent_findings')):
            with self.subTest(url=url):
                body = self._get(raw, url).get_json()
                self.assertEqual(body['count'], len(body[key]))
                self.assertEqual(body['count'], 2)                  # one per project in the portfolio
                self.assertTrue(all(not f['title'].startswith('driftwood') for f in body[key]))
                limited = self._get(raw, url + '?limit=1').get_json()
                self.assertEqual(limited['count'], 1)
                self.assertFalse(limited[key][0]['title'].startswith('driftwood'))

    def test_v1_lifecycle_events_of_an_outside_finding_read_like_a_missing_one(self):
        from models.native import NativeFinding, NativeFindingLifecycleEvent, NativeTest, NativeEnvironment
        other_finding = (self.db.session.query(NativeFinding).join(NativeTest).join(NativeEnvironment)
                         .filter(NativeEnvironment.product_id == self.other.id).first())
        self.db.session.add(NativeFindingLifecycleEvent(finding_id=other_finding.id, event_type='closed'))
        self.db.session.commit()
        raw = self._token(project_ids=[self.project.id])
        outside = self._get(raw, f'/api/v1/findings/{other_finding.id}/lifecycle-events').get_json()
        self.assertEqual((outside['count'], outside['events']), (0, []))
        everything = self._get(self._token(all_projects=True),
                               f'/api/v1/findings/{other_finding.id}/lifecycle-events').get_json()
        self.assertEqual(everything['count'], 1)
