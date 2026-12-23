"""PERF-02: the slow-request fixes, pinned (internal plan PERF-02).

Each test holds one measured improvement: a query-count ceiling where the fix removed a per-row or per-user
loop, and an equality check where the fix rewrote a query or reused a result -- so a loop cannot creep back
without a test going red, and the rewritten query cannot drift from the one it replaced.
"""
import unittest
from contextlib import contextmanager
from datetime import date, timedelta
from unittest.mock import patch

from sqlalchemy import and_, exists, text
from sqlalchemy.orm import aliased

from tests import pg_support
from tests import sql_counter


@contextmanager
def recorded_statements(engine, needle=None):
    """Collect the SQL statements the engine executes inside the block (those containing `needle`, if given)."""
    where = None if needle is None else (lambda statement, params: needle in statement)
    with sql_counter.statements(engine, where=where) as seen:
        yield seen


class Perf02SlowRequestsTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        cls.app.config['CACHE'] = None
        with cls.app.app_context():
            from models import db
            db.create_all()
            cls._seed()
            db.session.remove()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.client = self.app.test_client()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixture ---------------------------------------------------------------------------------------------

    @classmethod
    def _seed(cls):
        from models import db, User
        from models.native import (
            NativeProduct, NativeProject, NativeEngagement, NativeEnvironment, NativeTest, NativeFinding,
            NativeProjectMember, NativeProductMember, NativeTeam, NativeTeamMember, NativeProjectTeam,
            NativeProductTeam, SLAInstanceConfig,
        )
        today = date.today()

        # The migrations create_app() ran already seed the instance policies: update, do not insert.
        for severity, days in (('Critical', 7), ('Medium', 30)):
            policy = db.session.query(SLAInstanceConfig).filter_by(severity=severity).first()
            if policy is None:
                policy = SLAInstanceConfig(severity=severity, days=days)
                db.session.add(policy)
            policy.days = days
            policy.enabled = True

        admin = User(id='perf02_admin', name='Perf Admin', email='perf02_admin@test.com')
        admin.role = 'admin'
        db.session.add(admin)
        cls.admin_id = admin.id

        portfolio = NativeProduct(name='Platform')
        db.session.add(portfolio)
        db.session.flush()
        cls.portfolio_id = portfolio.id

        projects = []
        for name in ('platform-api', 'platform-web'):
            project = NativeProject(name=name, prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            engagement = NativeEngagement(product_id=project.id, name=f'{name}-eng')
            db.session.add(engagement)
            db.session.flush()
            env = NativeEnvironment(project_id=engagement.id, product_id=project.id, name='prod', type='ci_cd')
            db.session.add(env)
            db.session.flush()
            projects.append((project, env))
        (cls.p1, env1), (cls.p2, env2) = projects
        cls.p1_id, cls.p2_id = cls.p1.id, cls.p2.id

        def test(env, title, service):
            t = NativeTest(environment_id=env.id, scan_date=today, title=title, service=service)
            db.session.add(t)
            db.session.flush()
            return t

        # Streams: (env1, trivy, api) has two tests; (env1, semgrep, api) one; the NULL/NULL stream in env2 two.
        t1 = test(env1, 'trivy', 'api')
        t2 = test(env1, 'trivy', 'api')
        t3 = test(env1, 'semgrep', 'api')
        t4 = test(env2, None, None)
        t5 = test(env2, None, None)
        cls.first_tests = {t1.id, t3.id, t4.id}
        cls.later_tests = {t2.id, t5.id}

        def finding(t, title, severity, duplicate=False, days_ago=3):
            f = NativeFinding(test_id=t.id, title=title, severity=severity, active=True, false_p=False,
                              duplicate=duplicate, out_of_scope=False, risk_accepted=False,
                              date=today - timedelta(days=days_ago),
                              sla_expiration_date=today + timedelta(days=10), priority=500, risk_level='medium')
            db.session.add(f)
            return f

        # Onboarding: 3 (t1) + 1 (t3) + 1 (t4) = 5. New: 2 (t2, the duplicate excluded) + 1 (t5) = 3.
        for i in range(3):
            finding(t1, f'first-import-{i}', 'Critical' if i % 2 else 'Medium')
        finding(t2, 'second-import-0', 'Critical')
        finding(t2, 'second-import-1', 'Medium')
        finding(t2, 'second-import-dup', 'Medium', duplicate=True)
        finding(t3, 'semgrep-first', 'Critical')
        finding(t4, 'null-stream-first', 'Medium')
        finding(t5, 'null-stream-second', 'Critical')
        # More rows for the workbench page: 24 across both projects, two severities.
        for i in range(12):
            finding(t2, f'api-bulk-{i}', 'Critical' if i % 2 else 'Medium', days_ago=20 + i)
            finding(t5, f'web-bulk-{i}', 'Critical' if i % 2 else 'Medium', days_ago=20 + i)

        # Developers with every kind of grant, one with none, one with two grants of different rank.
        def user(uid):
            u = User(id=uid, name=uid, email=f'{uid}@test.com')
            u.role = 'developer'
            db.session.add(u)
            return u
        for uid in ('dev_direct', 'dev_portfolio', 'dev_team_project', 'dev_team_portfolio', 'dev_none',
                    'dev_both'):
            user(uid)
        team_a = NativeTeam(name='Team A')
        team_b = NativeTeam(name='Team B')
        db.session.add_all([team_a, team_b])
        db.session.flush()
        db.session.add_all([
            NativeProjectMember(product_id=cls.p1_id, user_id='dev_direct', access_level='developer'),
            NativeProductMember(product_type_id=portfolio.id, user_id='dev_portfolio', access_level='maintainer'),
            NativeTeamMember(team_id=team_a.id, user_id='dev_team_project'),
            NativeProjectTeam(product_id=cls.p2_id, team_id=team_a.id, access_level='developer'),
            NativeTeamMember(team_id=team_b.id, user_id='dev_team_portfolio'),
            NativeProductTeam(product_type_id=portfolio.id, team_id=team_b.id, access_level='owner'),
            NativeProjectMember(product_id=cls.p1_id, user_id='dev_both', access_level='viewer'),
            NativeProductMember(product_type_id=portfolio.id, user_id='dev_both', access_level='owner'),
            NativeProjectMember(product_id=cls.p1_id, user_id=admin.id, access_level='maintainer'),
        ])
        db.session.commit()

    def login_admin(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin_id
            sess['_fresh'] = True

    # -- JIT -------------------------------------------------------------------------------------------------

    def test_app_connections_run_with_jit_off(self):
        """Every connection the app engine opens has `jit = off`, and the setting survives a rollback."""
        self.assertEqual(self.db.session.execute(text('SHOW jit')).scalar(), 'off')
        self.db.session.rollback()
        self.assertEqual(self.db.session.execute(text('SHOW jit')).scalar(), 'off')
        with self.db.engine.connect() as conn:
            self.assertEqual(conn.execute(text('SHOW jit')).scalar(), 'off')

    # -- settings --------------------------------------------------------------------------------------------

    def test_a_setting_is_read_once_per_request_and_sees_writes(self):
        from models import SystemSetting
        from services.settings_service import SettingsService
        settings = SettingsService()
        original = settings.get('GRADE_CAP_HIGH')  # seeded by the migrations, restored at the end
        try:
            with self.app.test_request_context('/'):
                with recorded_statements(self.db.engine, 'FROM system_setting') as seen:
                    for _ in range(5):
                        self.assertEqual(settings.get('GRADE_CAP_HIGH', '60'), '60')
                self.assertEqual(len(seen), 1)

                with recorded_statements(self.db.engine, 'FROM system_setting') as seen:
                    many = settings.get_many(['GRADE_CAP_HIGH', 'GRADE_CAP_LOW', 'PERF02_ABSENT'],
                                             defaults={'GRADE_CAP_LOW': '95'})
                self.assertEqual(many, {'GRADE_CAP_HIGH': '60', 'GRADE_CAP_LOW': '95', 'PERF02_ABSENT': None})
                self.assertEqual(len(seen), 1, 'only the keys not yet in the memo are read')
                with recorded_statements(self.db.engine, 'FROM system_setting') as seen:
                    settings.get('GRADE_CAP_LOW')
                    settings.get('PERF02_ABSENT')
                self.assertEqual(seen, [], 'get_many fills the memo for get()')

                # A write through the service is visible at once ...
                self.assertTrue(settings.set('GRADE_CAP_HIGH', '61'))
                self.assertEqual(settings.get('GRADE_CAP_HIGH', '60'), '61')
                # ... and so is a write that bypasses it: any flush touching system_setting empties the memo.
                row = self.db.session.get(SystemSetting, 'GRADE_CAP_HIGH')
                row.value = '62'
                self.db.session.flush()
                self.assertEqual(settings.get('GRADE_CAP_HIGH', '60'), '62')
                self.db.session.commit()

            # Outside a request there is no memo: a job that polls a setting sees every change. (The session is
            # cleared first so the identity map, which answers for a row something still references, is empty.)
            del row
            self.db.session.remove()
            with recorded_statements(self.db.engine, 'FROM system_setting') as seen:
                settings.get('GRADE_CAP_HIGH')
                settings.get('GRADE_CAP_HIGH')
            self.assertEqual(len(seen), 2)
        finally:
            if original is None:
                settings.delete('GRADE_CAP_HIGH')
            else:
                settings.set('GRADE_CAP_HIGH', original)

    def test_the_memo_ends_with_its_request_when_the_app_context_outlives_it(self):
        """A request run inside an app context that outlives it (a test, a CLI command) shares that context's `g`.
        The memo must still end with the request, or a setting written between two requests reads stale (the
        What's new highlights test saw the old switch value this way)."""
        from flask import g
        from services.settings_service import _MEMO_ATTR, SettingsService
        settings = SettingsService()
        original = settings.get('GRADE_CAP_HIGH')
        try:
            with self.app.app_context():                       # the outer context the requests below reuse
                with self.app.test_request_context('/'):
                    settings.get('GRADE_CAP_HIGH')
                    self.assertIsNotNone(getattr(g, _MEMO_ATTR, None))
                self.assertIsNone(getattr(g, _MEMO_ATTR, None), 'the memo ends with its request')
                settings.set('GRADE_CAP_HIGH', '63')           # written outside any request
                with self.app.test_request_context('/'):
                    self.assertEqual(settings.get('GRADE_CAP_HIGH', '60'), '63')
        finally:
            if original is None:
                settings.delete('GRADE_CAP_HIGH')
            else:
                settings.set('GRADE_CAP_HIGH', original)

    def test_grading_settings_are_one_query_with_the_same_values(self):
        from services.findings_service import FindingsService
        from services.settings_service import SettingsService
        expected = {key: (value if key == 'GRADING_ENABLED' else int(value))
                    for key, value in FindingsService.GRADING_SETTING_DEFAULTS.items()}
        with self.app.test_request_context('/'):
            with recorded_statements(self.db.engine, 'FROM system_setting') as seen:
                self.assertEqual(FindingsService.get_grading_settings(), expected)
            self.assertEqual(len(seen), 1)
            settings = SettingsService()
            original = settings.get('GRADE_CAP_HIGH')
            try:
                settings.set('GRADE_CAP_HIGH', '61')
                self.assertEqual(FindingsService.get_grading_settings()['GRADE_CAP_HIGH'], 61)
            finally:
                if original is None:
                    settings.delete('GRADE_CAP_HIGH')
                else:
                    settings.set('GRADE_CAP_HIGH', original)

    # -- workbench and project page ------------------------------------------------------------------------

    def test_workbench_page_resolves_each_sla_policy_once(self):
        """/findings: one policy lookup per distinct (project, severity), not one per row; same rows either way."""
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import workbench_row, workbench_rows
        self.login_admin()
        # SLAProjectConfig (the first step of get_sla_policy) is table `sla_product_config`.
        with recorded_statements(self.db.engine, 'FROM sla_product_config ') as seen:
            response = self.client.get('/findings')
        self.assertEqual(response.status_code, 200)
        self.assertGreater(len(seen), 0)
        # 2 projects x 2 severities among the rows, plus the page's own lookups; it was one per row (24 here).
        self.assertLessEqual(len(seen), 6, 'a lookup per distinct (project, severity), not per row')

        dojo = self.app.config['DOJO_SERVICE']
        with self.app.test_request_context('/findings'):
            raw = dojo.get_all_findings(active_only=True, limit=50)
            self.assertGreaterEqual(len(raw), 20)
            self.assertEqual(workbench_rows(raw), [workbench_row(f) for f in raw])

    def test_project_page_resolves_each_sla_policy_once(self):
        self.login_admin()
        with recorded_statements(self.db.engine, 'FROM sla_product_config ') as seen:
            response = self.client.get(f'/project/{self.p1_id}')
        self.assertEqual(response.status_code, 200)
        self.assertLessEqual(len(seen), 4, 'two severities on the page, not one lookup per row')

    # -- metrics flow ----------------------------------------------------------------------------------------

    def test_flow_page_computes_each_window_once(self):
        import services.metrics_flow_service as flow_service
        windows = {'compute_flow': [], 'compute_mttr': [], 'compute_sla_outcomes': []}

        def spy(name):
            original = getattr(flow_service, name)

            def _spy(session, start_date, end_date, **kw):
                windows[name].append((start_date, end_date))
                return original(session, start_date, end_date, **kw)
            return _spy

        self.login_admin()
        with patch.object(flow_service, 'compute_flow', spy('compute_flow')), \
                patch.object(flow_service, 'compute_mttr', spy('compute_mttr')), \
                patch.object(flow_service, 'compute_sla_outcomes', spy('compute_sla_outcomes')):
            response = self.client.get('/metrics/flow')
        self.assertEqual(response.status_code, 200)
        for name, calls in windows.items():
            self.assertEqual(len(calls), 2, f'{name}: the page window and the prior window, once each: {calls}')
            self.assertEqual(len(set(calls)), 2, f'{name} computed the same window twice: {calls}')

    def test_period_comparison_reuses_the_current_window_unchanged(self):
        from services.metrics_flow_service import (compute_flow, compute_mttr, compute_period_comparison,
                                                   compute_sla_outcomes)
        session = self.db.session
        end, start = date.today(), date.today() - timedelta(days=13)
        kw = dict(project_ids=[self.p1_id, self.p2_id], today=date.today())
        fresh = compute_period_comparison(session, start, end, **kw)
        current = {'flow': compute_flow(session, start, end, project_ids=kw['project_ids']),
                   'mttr': compute_mttr(session, start, end, project_ids=kw['project_ids']),
                   'sla': compute_sla_outcomes(session, start, end, project_ids=kw['project_ids'])}
        self.assertEqual(compute_period_comparison(session, start, end, current=current, **kw), fresh)

    def test_onboarding_is_the_first_test_of_its_stream(self):
        """The hashed `GROUP BY` set says exactly what the old correlated `NOT EXISTS` said, for every test."""
        from models.native import NativeTest
        from services.metrics_flow_service import _is_onboarding, compute_flow
        earlier = aliased(NativeTest)
        reference = ~exists().where(and_(
            earlier.environment_id == NativeTest.environment_id,
            earlier.scan_tool_id.is_not_distinct_from(NativeTest.scan_tool_id),
            earlier.title.is_not_distinct_from(NativeTest.title),
            earlier.service.is_not_distinct_from(NativeTest.service),
            earlier.id < NativeTest.id,
        ))
        rows = self.db.session.query(NativeTest.id, reference.label('old'), _is_onboarding().label('new')).all()
        self.assertGreaterEqual(len(rows), 5)
        self.assertEqual({tid: new for tid, _, new in rows}, {tid: old for tid, old, _ in rows})
        self.assertEqual({tid for tid, _, new in rows if new} & (self.first_tests | self.later_tests),
                         self.first_tests)

        totals = compute_flow(self.db.session, date.today() - timedelta(days=6), date.today(),
                              project_ids=[self.p1_id, self.p2_id])['totals']
        self.assertEqual((totals['onboarding'], totals['new']), (5, 3))

    # -- developers ------------------------------------------------------------------------------------------

    def test_bulk_access_maps_match_the_per_user_map(self):
        from models import User
        from services.access_service import get_user_project_access_map, get_user_project_access_maps_bulk
        bulk = get_user_project_access_maps_bulk()
        users = self.db.session.query(User).filter(User.id.like('dev_%')).all()
        self.assertEqual(len(users), 6)
        for user in users:
            self.assertEqual(bulk.get(user.id, {}), get_user_project_access_map(user), user.id)
        self.assertEqual(bulk['dev_both'], {self.p1_id: 'owner', self.p2_id: 'owner'})
        self.assertEqual(bulk['dev_team_project'], {self.p2_id: 'developer'})
        self.assertNotIn('dev_none', bulk)

    def test_developers_page_reads_grants_and_settings_a_fixed_number_of_times(self):
        self.login_admin()
        with recorded_statements(self.db.engine) as seen:
            response = self.client.get('/developers')
        setting_keys = []
        for statement, params in seen.records:
            if 'FROM system_setting' in statement and isinstance(params, dict):
                setting_keys.extend(str(v) for v in params.values() if isinstance(v, str))
        self.assertEqual(response.status_code, 200)
        # One bulk read per grant table for all users, plus the signed-in user's own sidebar lookups; the
        # ceilings do not grow with the seven users on the page (it was six grant queries per user).
        for needle, ceiling in (('FROM n_project_member', 3), ('FROM n_product_member', 3),
                                ('FROM n_team_member', 6)):
            count = sum(1 for s in seen if needle in s)
            self.assertLessEqual(count, ceiling, f'{needle}: {count} queries for 7 users')
            self.assertLess(count, 7, f'{needle}: one query per user is back ({count})')
        # Settings: no key is read twice in one request. A fixed ceiling broke each time the page chrome gained a
        # setting (the locale and the intel feed added three); a key read again is the regression this guards.
        self.assertTrue(setting_keys, 'the page reads its settings from the database')
        repeated = sorted({k for k in setting_keys if setting_keys.count(k) > 1})
        self.assertEqual(repeated, [], f'setting keys read more than once in one request: {repeated}')


if __name__ == '__main__':
    unittest.main()
