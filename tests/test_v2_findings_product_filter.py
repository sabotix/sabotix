"""GET /api/v2/findings/?product_id= filters on NativeEnvironment.product_id alone (api-latency follow-up, 2026-10-17).

The filter used to be `product_id == X OR engagement.has(product_id=X)`. Under the 0.8.17 `ORDER BY id LIMIT` its
selectivity guess made PostgreSQL walk the whole finding primary key and read every active finding to collect a few
hundred (EXPLAIN on the benchmark seed: 88.6 ms; 1.4 ms without the branch). Migration 061 copied every engagement's
product_id into its environment and nothing writes it afterwards, so the branch never matched a row the first
condition missed. The old query stays in this file as the oracle: every filter combination must return the same ids,
in the same order, with the same total, for environments of both kinds.
"""
import os
import unittest

from tests import pg_support, sql_counter

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

SEVERITIES = ('Critical', 'High', 'Medium', 'Low')
RISK_LEVELS = ('critical', 'high', 'low')


class ProductFilterTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        os.environ.pop('API_KEY', None)
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db
        from models.native import NativeProduct
        from services.api_token_service import generate_api_token
        cls.db = db
        portfolio = NativeProduct(name='contoso')
        db.session.add(portfolio)
        db.session.flush()
        cls.counter = 0
        # Project A has an environment created after the engagement merge (no engagement row) and one the way
        # migration 061 left an old one (engagement row, product_id copied from it). Project B is old-style only,
        # project C is post-merge only: findings in other projects must never leak in.
        cls.project_a = cls._project('contoso-engine', portfolio)
        cls.project_b = cls._project('contoso-gateway', portfolio)
        cls.project_c = cls._project('contoso-empty', portfolio)
        cls._environment(cls.project_a, 'Tag Release', old_style=False, findings=40)
        cls._environment(cls.project_a, 'Main Branch', old_style=True, findings=30)
        cls._environment(cls.project_b, 'Main Branch', old_style=True, findings=25)
        cls._environment(cls.project_b, 'Tag Release', old_style=False, findings=15)
        cls._environment(cls.project_c, 'Tag Release', old_style=False, findings=0)
        _, cls.all_token = generate_api_token('product-filter-all', scopes='read', all_projects=True)
        _, cls.a_token = generate_api_token('product-filter-a', scopes='read', project_ids=[cls.project_a.id])
        _, cls.b_token = generate_api_token('product-filter-b', scopes='read', project_ids=[cls.project_b.id])
        _, cls.ab_token = generate_api_token('product-filter-ab', scopes='read',
                                             project_ids=[cls.project_a.id, cls.project_b.id])
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    @classmethod
    def _project(cls, name, portfolio):
        from models.native import NativeProject
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        cls.db.session.add(project)
        cls.db.session.flush()
        return project

    @classmethod
    def _environment(cls, project, name, old_style, findings):
        from models.native import NativeEngagement, NativeEnvironment, NativeFinding, NativeTest
        db = cls.db
        engagement_id = None
        if old_style:
            engagement = NativeEngagement(name=f'{project.name}-{name}', product_id=project.id)
            db.session.add(engagement)
            db.session.flush()
            engagement_id = engagement.id
        # Both columns exactly as migration 061's backfill left an old environment: project_id still names the
        # engagement, product_id is that engagement's product_id.
        env = NativeEnvironment(name=name, product_id=project.id, project_id=engagement_id)
        db.session.add(env)
        db.session.flush()
        test = NativeTest(environment_id=env.id, title=f'{project.name} {name} scan')
        db.session.add(test)
        db.session.flush()
        rows = []
        for i in range(findings):
            cls.counter += 1
            n = cls.counter
            rows.append(dict(
                test_id=test.id, title=f'{project.name} finding {n:03d}', severity=SEVERITIES[n % 4],
                active=n % 5 != 0, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                cve=f'CVE-2026-{n:04d}' if n % 3 == 0 else None, priority=(n * 7) % 100,
                risk_level=RISK_LEVELS[n % 3], component_name=f'pkg-{n % 11}'))
        if rows:
            db.session.bulk_insert_mappings(NativeFinding, rows)
        db.session.flush()

    # -- the oracle: the filter as it was before this change ---------------------------------------------------------

    def old_ids(self, product_id, active=None, risk_level=None, min_priority=None, search=None, token_projects=None):
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        from services.findings_service import findings_of_projects
        query = self.db.session.query(NativeFinding)
        if token_projects is not None:
            query = query.filter(findings_of_projects(token_projects))
        if active is not None:
            query = query.filter(NativeFinding.active == active)
        query = (
            query.join(NativeTest).join(NativeEnvironment)
            .filter((NativeEnvironment.product_id == str(product_id)) |
                    (NativeEnvironment.engagement.has(product_id=str(product_id))))
        )
        if risk_level:
            query = query.filter(NativeFinding.risk_level == risk_level)
        if min_priority is not None:
            query = query.filter(NativeFinding.priority >= min_priority)
        if search:
            like = f'%{search}%'
            query = query.filter(NativeFinding.title.ilike(like) | NativeFinding.cve.ilike(like) |
                                 NativeFinding.component_name.ilike(like) | NativeFinding.description.ilike(like))
        return [row[0] for row in query.with_entities(NativeFinding.id).order_by(NativeFinding.id).all()]

    def get(self, query, raw=None):
        from flask import g
        for key in ('api_token', 'api_client', '_login_user'):
            g.pop(key, None)
        return self.app.test_client().get(f'/api/v2/findings/?{query}',
                                          headers={'Authorization': f'Token {raw or self.all_token}'})

    def all_pages(self, query, raw=None, limit=7):
        """Every page of the answer, concatenated: (ids, total of the first page, X-Total-Count of the first page)."""
        ids, offset, first = [], 0, None
        while True:
            resp = self.get(f'{query}&limit={limit}&offset={offset}', raw)
            self.assertEqual(resp.status_code, 200, resp.get_data())
            body = resp.get_json()
            first = first or (body['total'], resp.headers['X-Total-Count'])
            ids += [row['id'] for row in body['results']]
            if not body['next']:
                return ids, first[0], first[1]
            offset += limit

    # -- tests -------------------------------------------------------------------------------------------------------

    def test_the_seed_has_both_kinds_of_environment_and_findings_in_other_projects(self):
        from models.native import NativeEnvironment
        envs = {e.name + str(e.product_id): e for e in self.db.session.query(NativeEnvironment).all()}
        old = envs[f'Main Branch{self.project_a.id}']
        new = envs[f'Tag Release{self.project_a.id}']
        self.assertIsNotNone(old.project_id)
        self.assertEqual(old.engagement.product_id, old.product_id)
        self.assertIsNone(new.project_id)
        self.assertNotEqual(self.old_ids(self.project_a.id), self.old_ids(self.project_b.id))
        self.assertEqual(self.old_ids(self.project_c.id), [])

    def test_every_filter_combination_matches_the_old_query(self):
        combos = [
            dict(),
            dict(active=True),
            dict(active=False),
            dict(risk_level='critical'),
            dict(active=True, risk_level='high'),
            dict(min_priority=50),
            dict(active=True, min_priority=90),
            dict(min_priority=0),
            dict(search='pkg-3'),
            dict(search='CVE-2026-00'),
            dict(search='finding 01'),
            dict(search='no-such-text'),
            dict(active=True, risk_level='low', min_priority=20, search='pkg-'),
        ]
        checked = 0
        for project in (self.project_a, self.project_b, self.project_c):
            for combo in combos:
                parts = [f'product_id={project.id}']
                if 'active' in combo:
                    parts.append(f"active={'true' if combo['active'] else 'false'}")
                if 'risk_level' in combo:
                    parts.append(f"risk_level={combo['risk_level']}")
                if 'min_priority' in combo:
                    parts.append(f"min_priority={combo['min_priority']}")
                if 'search' in combo:
                    parts.append(f"search={combo['search']}")
                expected = self.old_ids(project.id, **combo)
                got, total, header = self.all_pages('&'.join(parts))
                self.assertEqual(got, expected, (project.name, combo))
                self.assertEqual(total, len(expected), (project.name, combo))
                self.assertEqual(header, str(len(expected)), (project.name, combo))
                checked += 1
        self.assertEqual(checked, len(combos) * 3)

    def test_both_kinds_of_environment_are_in_the_answer(self):
        from models.native import NativeFinding, NativeTest
        ids = self.old_ids(self.project_a.id)
        self.assertEqual(len(ids), 70)
        got, total, _ = self.all_pages(f'product_id={self.project_a.id}', limit=1000)
        self.assertEqual(got, ids)
        self.assertEqual(total, 70)
        environments = {env_id for (env_id,) in self.db.session.query(NativeTest.environment_id)
                        .join(NativeFinding, NativeFinding.test_id == NativeTest.id)
                        .filter(NativeFinding.id.in_(got)).distinct()}
        self.assertEqual(len(environments), 2)

    def test_paging_offsets_and_headers_match(self):
        query = f'product_id={self.project_b.id}&active=true'
        expected = self.old_ids(self.project_b.id, active=True)
        self.assertGreater(len(expected), 20)
        for limit, offset in ((1, 0), (5, 5), (10, 3), (1000, 0), (7, len(expected) - 1), (7, len(expected)), (5, 500)):
            resp = self.get(f'{query}&limit={limit}&offset={offset}')
            body = resp.get_json()
            self.assertEqual([r['id'] for r in body['results']], expected[offset:offset + limit], (limit, offset))
            self.assertEqual(body['total'], len(expected), (limit, offset))
            self.assertEqual(resp.headers['X-Total-Count'], str(len(expected)))
            self.assertEqual(body['next'] is not None, offset + len(body['results']) < len(expected))
            self.assertEqual(body['previous'] is not None, offset > 0)
        # without a limit: the deprecated default page, same rows
        resp = self.get(query)
        self.assertEqual([r['id'] for r in resp.get_json()['results']], expected)
        self.assertIn('Deprecation', resp.headers)

    def test_token_scopes_match_the_old_query(self):
        for raw, allowed in ((self.a_token, [self.project_a.id]), (self.b_token, [self.project_b.id]),
                             (self.ab_token, [self.project_a.id, self.project_b.id]), (self.all_token, None)):
            for project in (self.project_a, self.project_b, self.project_c):
                for extra, kwargs in (('', {}), ('&active=true&risk_level=high', dict(active=True, risk_level='high'))):
                    expected = self.old_ids(project.id, token_projects=allowed, **kwargs)
                    got, total, header = self.all_pages(f'product_id={project.id}{extra}', raw)
                    self.assertEqual(got, expected, (allowed, project.name, extra))
                    self.assertEqual((total, header), (len(expected), str(len(expected))))
        # a token for B asking for A's product gets an empty page, not A's findings
        self.assertEqual(self.get(f'product_id={self.project_a.id}', self.b_token).get_json()['results'], [])

    def test_a_product_with_no_findings_and_an_unknown_product_answer_empty(self):
        for product_id in (self.project_c.id, 99999):
            body = self.get(f'product_id={product_id}').get_json()
            self.assertEqual((body['count'], body['total'], body['results']), (0, 0, []))

    def test_the_statement_has_no_engagement_branch(self):
        """The plan check: the filter is one comparison on n_environment.product_id; there is no subquery on the
        engagement table (n_project), whose selectivity guess is what made the planner walk the finding key."""
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            resp = self.get(f'product_id={self.project_a.id}&active=true&limit=10')
        self.assertEqual(resp.status_code, 200)
        findings = [s for s in seen if 'FROM n_finding' in s]
        self.assertTrue(findings, list(seen))
        for statement in findings:
            self.assertNotIn('n_project', statement)
            self.assertNotIn('EXISTS', statement.upper())
            self.assertIn('n_environment.product_id', statement)


if __name__ == '__main__':
    unittest.main()
