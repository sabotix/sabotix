"""The `product_id OR engagement.has(product_id=...)` filter is gone from six more places (2026-10-17 follow-up to
tests/test_v2_findings_product_filter.py).

Production check 2026-10-17: 0 of 143 environments with an engagement differ from it, 0 of 198 have no project id,
and nothing assigns an environment's product_id after creation. So the engagement branch never matched a row the
plain `NativeEnvironment.product_id == X` missed, and it only misled the planner. The changed places:

  * routes.api_v2.get_active_stats
  * utils.priority_recompute._count_findings_for_product
  * services.priority_service.recompute_findings_for_product and _env_score
  * services.dedup_service.DedupService.build_dedup_cache (product scope) and find_duplicate (product scope)

Each old filter stays in this file as the oracle. Every function must give the same answer as its oracle on seed data
with environments of both kinds (post-merge: no engagement row; old-style: an engagement row and a product_id copied
from it, the way migration 061 left it), with findings in other projects that must not leak in. For dedup, the
environment-scope rule is checked too: it never read the engagement and must not start.
"""
import os
import re
import unittest
from unittest import mock

from tests import pg_support, sql_counter

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')
N_PROJECT = re.compile(r'\bn_project\b')


class EngagementOrCleanupTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        os.environ.pop('API_KEY', None)
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db
        from models.native import NativeProduct, NativeScanTool
        cls.db = db
        portfolio = NativeProduct(name='contoso')
        tool = NativeScanTool(name='engor-scanner')
        db.session.add_all([portfolio, tool])
        db.session.flush()
        cls.tool_id = tool.id
        cls.counter = 0
        cls.envs = {}
        # A and B dedup across the product; C dedups inside one environment. Each has one environment of each kind.
        cls.project_a = cls._project('contoso-engine', portfolio, 'product')
        cls.project_b = cls._project('contoso-gateway', portfolio, 'product')
        cls.project_c = cls._project('contoso-worker', portfolio, 'environment')
        cls.project_d = cls._project('contoso-empty', portfolio, 'product')
        cls.project_e = cls._project('contoso-legacy-only', portfolio, 'product')
        cls.project_f = cls._project('contoso-merged-only', portfolio, 'product')
        cls._environment(cls.project_a, 'Production', old_style=True, findings=12)
        cls._environment(cls.project_a, 'Dev', old_style=False, findings=12)
        cls._environment(cls.project_b, 'staging', old_style=False, findings=10)
        cls._environment(cls.project_b, 'qa', old_style=True, findings=10)
        cls._environment(cls.project_c, 'Tag Release', old_style=False, findings=8)
        cls._environment(cls.project_c, 'Main Branch', old_style=True, findings=8)
        cls._environment(cls.project_d, 'Tag Release', old_style=False, findings=0)
        cls._environment(cls.project_e, 'Development', old_style=True, findings=4)
        cls._environment(cls.project_f, 'Test', old_style=False, findings=4)
        db.session.commit()
        cls.projects = (cls.project_a, cls.project_b, cls.project_c, cls.project_d, cls.project_e, cls.project_f)

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    @classmethod
    def _project(cls, name, portfolio, dedup_scope):
        from models.native import NativeProject
        project = NativeProject(name=name, prod_type_id=portfolio.id, dedup_enabled=True, dedup_scope=dedup_scope)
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
        # Both columns as migration 061's backfill left an old environment: project_id names the engagement and
        # product_id is that engagement's product_id. A post-merge environment has no engagement at all.
        env = NativeEnvironment(name=name, product_id=project.id, project_id=engagement_id)
        db.session.add(env)
        db.session.flush()
        test = NativeTest(environment_id=env.id, title=f'{project.name} {name} scan', scan_tool_id=cls.tool_id)
        db.session.add(test)
        db.session.flush()
        rows = []
        for i in range(findings):
            cls.counter += 1
            n = cls.counter
            rows.append(dict(
                test_id=test.id, title=f'{project.name} finding {n:03d}', severity=SEVERITIES[n % 5],
                active=n % 4 != 0, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                cve=f'CVE-2026-{n:04d}' if n % 3 == 0 else None, component_name=f'pkg-{n % 7}',
                # every identity is unique in the whole seed, so "first match" never depends on row order
                unique_id_from_tool=f'uid-{n}', hash_code=f'hash-{n:04d}'))
        if rows:
            db.session.bulk_insert_mappings(NativeFinding, rows)
        db.session.flush()
        cls.envs[(project.id, name)] = env

    def env(self, project, name):
        return self.envs[(project.id, name)]

    # -- the oracles: each filter as it was before this change ------------------------------------------------------

    @staticmethod
    def old_filter(product_id):
        from models.native import NativeEnvironment
        return (NativeEnvironment.product_id == product_id) | NativeEnvironment.engagement.has(product_id=product_id)

    def old_finding_ids(self, product_id):
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        return [row[0] for row in (
            self.db.session.query(NativeFinding.id)
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .filter(self.old_filter(product_id))
            .order_by(NativeFinding.id).all())]

    def old_active_stats(self, product_id):
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        res = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        findings = self.db.session.query(NativeFinding).join(NativeTest).join(NativeEnvironment).filter(
            (NativeEnvironment.product_id == product_id) | (NativeEnvironment.engagement.has(product_id=product_id)),
            NativeFinding.active == True).all()  # noqa: E712
        res["total"] = len(findings)
        for f in findings:
            sev = str(f.severity).lower()
            if sev in res:
                res[sev] += 1
        return res

    def old_env_score(self, product):
        from models.native import NativeEnvironment
        from services.priority_service import ENV_KEYWORDS
        envs = self.db.session.query(NativeEnvironment).filter(self.old_filter(product.id)).all()
        if not envs:
            return 50
        best = 0
        for env in envs:
            name = (env.name or '').lower()
            for keywords, score in ENV_KEYWORDS:
                if any(k in name for k in keywords):
                    best = max(best, score)
        return best if best > 0 else 50

    def old_dedup_cache(self, product, environment_id):
        """build_dedup_cache for restrict_to_scan_stream=False, with the old product-scope filter, as ids."""
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        from services.dedup_service import DedupService
        if not product.dedup_enabled:
            return {}, {}
        query = self.db.session.query(NativeFinding).join(NativeTest, NativeFinding.test_id == NativeTest.id)
        if product.dedup_scope == "environment":
            query = query.filter(NativeTest.environment_id == environment_id)
        else:
            query = (query.join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                     .filter((NativeEnvironment.product_id == product.id) |
                             (NativeEnvironment.engagement.has(product_id=product.id))))
        by_uid, by_hash = {}, {}
        for f in query.order_by(NativeFinding.active.desc(), NativeFinding.id).all():
            tool = f.test.scan_tool_id if f.test else None
            uid_key = DedupService.uid_key(tool, f.unique_id_from_tool)
            if uid_key is not None and uid_key not in by_uid:
                by_uid[uid_key] = f.id
            if f.hash_code and (tool, f.hash_code) not in by_hash:
                by_hash[(tool, f.hash_code)] = f.id
        return by_uid, by_hash

    def old_find_duplicate(self, product, environment_id, uid, hash_code, scan_tool_id):
        """find_duplicate without a cache and without a legacy hash, with the old scope filter: (finding id, how)."""
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        scope = (NativeFinding.test.has(NativeTest.environment_id == environment_id)
                 if product.dedup_scope == "environment"
                 else NativeFinding.test.has(NativeTest.environment.has(
                     (NativeEnvironment.product_id == product.id) |
                     NativeEnvironment.engagement.has(product_id=product.id))))
        if uid:
            match = (self.db.session.query(NativeFinding)
                     .filter(scope, NativeFinding.unique_id_from_tool == uid)
                     .filter(NativeFinding.test.has(NativeTest.scan_tool_id == scan_tool_id))
                     .order_by(NativeFinding.active.desc(), NativeFinding.id).first())
            if match:
                return match.id, 'unique_id'
        match = (self.db.session.query(NativeFinding)
                 .filter(scope, NativeFinding.hash_code == hash_code)
                 .filter(NativeFinding.test.has(NativeTest.scan_tool_id == scan_tool_id))
                 .order_by(NativeFinding.active.desc(), NativeFinding.id).first())
        return (match.id, 'hash') if match else (None, None)

    # -- helpers ----------------------------------------------------------------------------------------------------

    def finding_rows(self, project):
        """(id, uid, hash, environment id) of every finding of a project, oldest first."""
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        return (self.db.session.query(NativeFinding.id, NativeFinding.unique_id_from_tool, NativeFinding.hash_code,
                                      NativeTest.environment_id)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                .filter(NativeEnvironment.product_id == project.id).order_by(NativeFinding.id).all())

    def dedup(self):
        from services.dedup_service import DedupService
        return DedupService(self.db.session)

    def assert_no_engagement_table(self, seen, mark='n_environment.product_id'):
        """The statements that filter on the environment's project: one comparison, no n_project, no EXISTS."""
        relevant = [s for s in seen if 'n_environment' in s and 'n_finding' in s or 'FROM n_environment' in s]
        self.assertTrue(relevant, list(seen))
        for statement in relevant:
            self.assertIsNone(N_PROJECT.search(statement), statement)
            self.assertNotIn('EXISTS', statement.upper(), statement)
            self.assertIn(mark, statement)

    # -- tests ------------------------------------------------------------------------------------------------------

    def test_the_seed_has_both_kinds_of_environment_and_findings_in_other_projects(self):
        old = self.env(self.project_a, 'Production')
        new = self.env(self.project_a, 'Dev')
        self.assertIsNotNone(old.project_id)
        self.assertEqual(old.engagement.product_id, old.product_id)
        self.assertIsNone(new.project_id)
        self.assertIsNone(new.engagement)
        a, b = self.old_finding_ids(self.project_a.id), self.old_finding_ids(self.project_b.id)
        self.assertEqual((len(a), len(b)), (24, 20))
        self.assertFalse(set(a) & set(b))
        self.assertEqual(self.old_finding_ids(self.project_d.id), [])

    def test_get_active_stats_matches_the_old_query(self):
        from routes.api_v2 import get_active_stats
        for project in self.projects:
            expected = self.old_active_stats(project.id)
            self.assertEqual(get_active_stats(project.id), expected, project.name)
        total_a = get_active_stats(self.project_a.id)['total']
        self.assertGreater(total_a, 5)
        self.assertLess(total_a, len(self.old_finding_ids(self.project_a.id)))   # inactive findings stay out
        self.assertEqual(get_active_stats(self.project_d.id)['total'], 0)
        self.assertEqual(get_active_stats(None)['total'], 0)
        self.assertEqual(get_active_stats(99999)['total'], 0)

    def test_get_active_stats_statement_has_no_engagement_branch(self):
        from routes.api_v2 import get_active_stats
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            get_active_stats(self.project_a.id)
        self.assert_no_engagement_table(seen)

    def test_count_findings_for_product_matches_the_old_query(self):
        from utils.priority_recompute import _count_findings_for_product
        for project in self.projects:
            self.assertEqual(_count_findings_for_product(project.id), len(self.old_finding_ids(project.id)),
                             project.name)
        self.assertEqual(_count_findings_for_product(self.project_a.id), 24)
        self.assertEqual(_count_findings_for_product(99999), 0)

    def test_count_findings_statement_has_no_engagement_branch(self):
        from utils.priority_recompute import _count_findings_for_product
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            _count_findings_for_product(self.project_a.id)
        self.assert_no_engagement_table(seen)

    def test_recompute_walks_exactly_the_findings_of_the_old_filter(self):
        from services import priority_service
        for project in self.projects:
            expected = self.old_finding_ids(project.id)
            walked = []

            def record(finding, product, session, **kwargs):
                walked.append(finding.id)

            with mock.patch.object(priority_service, 'recompute_finding_priority', side_effect=record):
                # a small batch, so the keyset loop runs several times
                count = priority_service.recompute_findings_for_product(project.id, batch_size=5)
            self.assertEqual(walked, expected, project.name)
            self.assertEqual(count, len(expected), project.name)
        self.assertEqual(priority_service.recompute_findings_for_product(99999), 0)

    def test_recompute_statement_has_no_engagement_branch(self):
        from services import priority_service
        with mock.patch.object(priority_service, 'recompute_finding_priority'):
            with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
                priority_service.recompute_findings_for_product(self.project_a.id, batch_size=100)
        batches = [s for s in seen if 'FROM n_finding' in s]
        self.assertTrue(batches, list(seen))
        for statement in batches:
            self.assertIsNone(N_PROJECT.search(statement), statement)
            self.assertNotIn('EXISTS', statement.upper(), statement)
            self.assertIn('n_environment.product_id', statement)

    def test_env_score_matches_the_old_query(self):
        from services.priority_service import _env_score
        scores = {}
        for project in self.projects:
            scores[project.name] = _env_score(project)
            self.assertEqual(scores[project.name], self.old_env_score(project), project.name)
        # the seed spans every tier and both kinds of environment, so the equality is not a coincidence of one value
        self.assertEqual(scores, {
            'contoso-engine': 100,        # old-style 'Production' + post-merge 'Dev'
            'contoso-gateway': 60,        # post-merge 'staging' + old-style 'qa'
            'contoso-worker': 50,         # names with no keyword
            'contoso-empty': 50,          # post-merge 'Tag Release' only, no keyword
            'contoso-legacy-only': 10,    # old-style only
            'contoso-merged-only': 30,    # post-merge only
        })
        self.assertEqual(_env_score({'id': self.project_a.id}), 100)

    def test_env_score_statement_has_no_engagement_branch(self):
        from services.priority_service import _env_score
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            _env_score(self.project_a)
        self.assert_no_engagement_table(seen)

    def test_build_dedup_cache_matches_the_old_query_in_both_scopes(self):
        dedup = self.dedup()
        for project in (self.project_a, self.project_b, self.project_c, self.project_d, self.project_e,
                        self.project_f):
            for (pid, _name), env in sorted(self.envs.items()):
                if pid != project.id:
                    continue
                by_uid, by_hash = dedup.build_dedup_cache(project, env.id)
                expected_uid, expected_hash = self.old_dedup_cache(project, env.id)
                self.assertEqual({k: f.id for k, f in by_uid.items()}, expected_uid, (project.name, env.name))
                self.assertEqual({k: f.id for k, f in by_hash.items()}, expected_hash, (project.name, env.name))

    def test_product_scope_cache_holds_both_kinds_of_environment_and_nothing_from_other_projects(self):
        dedup = self.dedup()
        by_uid, by_hash = dedup.build_dedup_cache(self.project_a, self.env(self.project_a, 'Dev').id)
        own = {row[0] for row in self.finding_rows(self.project_a)}
        self.assertEqual({f.id for f in by_uid.values()}, own)
        self.assertEqual({f.id for f in by_hash.values()}, own)
        self.assertEqual(len(own), 24)
        environments = {f.test.environment_id for f in by_uid.values()}
        self.assertEqual(environments, {self.env(self.project_a, 'Production').id, self.env(self.project_a, 'Dev').id})
        others = {row[0] for p in (self.project_b, self.project_c, self.project_e, self.project_f)
                  for row in self.finding_rows(p)}
        self.assertFalse(own & others)
        self.assertFalse({f.id for f in by_uid.values()} & others)

    def test_environment_scope_cache_still_reads_one_environment(self):
        dedup = self.dedup()
        for name in ('Tag Release', 'Main Branch'):
            env = self.env(self.project_c, name)
            by_uid, by_hash = dedup.build_dedup_cache(self.project_c, env.id)
            self.assertEqual(len(by_uid), 8, name)
            self.assertEqual({f.test.environment_id for f in by_uid.values()}, {env.id}, name)
            self.assertEqual({f.test.environment_id for f in by_hash.values()}, {env.id}, name)

    def test_a_project_that_does_not_dedup_still_gets_an_empty_cache(self):
        from models.native import NativeProject
        project = self.db.session.get(NativeProject, self.project_a.id)
        project.dedup_enabled = False
        try:
            self.assertEqual(self.dedup().build_dedup_cache(project, self.env(project, 'Dev').id), ({}, {}))
        finally:
            project.dedup_enabled = True
            self.db.session.flush()

    def test_build_dedup_cache_statement_has_no_engagement_branch(self):
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            self.dedup().build_dedup_cache(self.project_a, self.env(self.project_a, 'Dev').id)
        cache_query = [s for s in seen if 'FROM n_finding' in s]
        self.assertEqual(len(cache_query), 1, list(seen))
        self.assertIsNone(N_PROJECT.search(cache_query[0]), cache_query[0])
        self.assertNotIn('EXISTS', cache_query[0].upper())
        self.assertIn('n_environment.product_id', cache_query[0])

    def test_find_duplicate_matches_the_old_query_for_every_stored_identity(self):
        dedup = self.dedup()
        from services.parsers.base import ParsedFinding
        checked = matched = 0
        for project in (self.project_a, self.project_b, self.project_c):
            envs = [env for (pid, _n), env in sorted(self.envs.items()) if pid == project.id]
            own_rows = self.finding_rows(project)
            other_rows = [row for p in (self.project_a, self.project_b, self.project_c) if p is not project
                          for row in self.finding_rows(p)]
            for env in envs:
                # identities stored in this project (in either of its environments) and in the other projects
                for _id, uid, hash_code, _env_id in own_rows + other_rows:
                    for by_uid_only, by_hash_only in ((True, False), (False, True)):
                        finding = ParsedFinding(title='t', severity='High', description='d',
                                                unique_id_from_tool=uid if by_uid_only else '')
                        code = hash_code if by_hash_only else 'hash-not-stored'
                        got, how = dedup.find_duplicate(finding, code, project, env.id, scan_tool_id=self.tool_id)
                        expected = self.old_find_duplicate(project, env.id, finding.unique_id_from_tool, code,
                                                           self.tool_id)
                        self.assertEqual((got.id if got else None, how), expected, (project.name, env.name, uid))
                        checked += 1
                        matched += got is not None
        self.assertGreater(matched, 100)
        self.assertGreater(checked, matched)   # the other projects' identities found nothing

    def test_find_duplicate_scope_rules(self):
        from services.parsers.base import ParsedFinding
        dedup = self.dedup()
        rows_a = self.finding_rows(self.project_a)
        prod_env, dev_env = self.env(self.project_a, 'Production'), self.env(self.project_a, 'Dev')
        in_production = next(row for row in rows_a if row[3] == prod_env.id)
        in_dev = next(row for row in rows_a if row[3] == dev_env.id)
        # product scope: an upload into Dev finds the finding stored under the old-style Production environment, and
        # the other way round
        for stored, upload_env in ((in_production, dev_env), (in_dev, prod_env)):
            finding = ParsedFinding(title='t', severity='High', description='d', unique_id_from_tool=stored[1])
            got, how = dedup.find_duplicate(finding, 'x', self.project_a, upload_env.id, scan_tool_id=self.tool_id)
            self.assertEqual((got.id, how), (stored[0], 'unique_id'))
        # ... never one of another project
        foreign = self.finding_rows(self.project_b)[0]
        finding = ParsedFinding(title='t', severity='High', description='d', unique_id_from_tool=foreign[1])
        self.assertEqual(dedup.find_duplicate(finding, foreign[2], self.project_a, dev_env.id,
                                              scan_tool_id=self.tool_id), (None, None))
        # environment scope (project C): only the environment the upload goes into
        tag, main = self.env(self.project_c, 'Tag Release'), self.env(self.project_c, 'Main Branch')
        in_main = next(row for row in self.finding_rows(self.project_c) if row[3] == main.id)
        finding = ParsedFinding(title='t', severity='High', description='d', unique_id_from_tool=in_main[1])
        self.assertEqual(dedup.find_duplicate(finding, in_main[2], self.project_c, tag.id, scan_tool_id=self.tool_id),
                         (None, None))
        got, how = dedup.find_duplicate(finding, in_main[2], self.project_c, main.id, scan_tool_id=self.tool_id)
        self.assertEqual((got.id, how), (in_main[0], 'unique_id'))

    def test_find_duplicate_statement_has_no_engagement_branch(self):
        from services.parsers.base import ParsedFinding
        stored = self.finding_rows(self.project_a)[0]
        finding = ParsedFinding(title='t', severity='High', description='d', unique_id_from_tool=stored[1])
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            self.dedup().find_duplicate(finding, stored[2], self.project_a, self.env(self.project_a, 'Dev').id,
                                        scan_tool_id=self.tool_id)
        lookups = [s for s in seen if 'FROM n_finding' in s]
        self.assertTrue(lookups, list(seen))
        for statement in lookups:
            self.assertIsNone(N_PROJECT.search(statement), statement)
            self.assertIn('n_environment.product_id', statement)

    def test_the_oracles_do_read_the_engagement_table(self):
        """The statement checks above mean something only if the old form really had the n_project subquery."""
        from models.native import NativeEnvironment
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            self.db.session.query(NativeEnvironment.id).filter(self.old_filter(self.project_a.id)).all()
        self.assertTrue(any(N_PROJECT.search(s) for s in seen), list(seen))


if __name__ == '__main__':
    unittest.main()
