"""MCON-07: the metrics pages' SELECT reductions answer exactly what the code they replaced answered.

Each reduction keeps a reference it can be compared with: the light project index against `get_all_products()`,
the one-query owner against `get_primary_contacts_for_project()`, the per-request access map against
`get_user_project_access_map()`. The folded statements (upload rejections, flow series, MTTR) are pinned to one
SELECT each; their numbers are covered by the page and service tests that already existed.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"


from tests import pg_support
from tests import sql_counter
from app import create_app
from models import db, User
from models.dashboard import UploadRejection, ApiToken
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool, NativeFinding,
    NativeProjectMember, NativeProductMember, NativeProjectTeam, NativeProductTeam, NativeTeam, NativeTeamMember,
    SLAInstanceConfig,
)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        db.session.remove()
        self.ctx.pop()

    def _selects(self, fn):
        """(result, SELECT count) of `fn()`."""
        with sql_counter.statements(db.engine, kinds=('select', 'with')) as statements:
            result = fn()
        self.last_statements = statements
        return result, len(statements)

    def _user(self, uid, name=None, role='developer'):
        u = User(id=uid, name=name, email=f'{uid}@mcon07.test')
        u.role = role
        db.session.add(u)
        return u


class LightProjectIndexTestCase(_Base):
    """`get_metrics_project_index()` is `get_all_products()` cut down to what the metrics pages read."""

    def setUp(self):
        super().setUp()
        for sev in ('Critical', 'High', 'Medium', 'Low'):
            if db.session.query(SLAInstanceConfig).filter_by(severity=sev).first() is None:
                db.session.add(SLAInstanceConfig(severity=sev, days=30, enabled=True))
        apps = NativeProduct(name='Apps')
        rnd = NativeProduct(name='Research and Development')
        db.session.add_all([apps, rnd])
        db.session.flush()
        tool = NativeScanTool(name='Trivy Scan')
        db.session.add(tool)
        db.session.flush()
        self.projects = {}
        specs = [('b-api', apps.id, {}), ('A-web', apps.id, {'out_of_development': True}),
                 ('c-lab', rnd.id, {}), ('d-kept', rnd.id, {}), ('e-orphan', None, {'grading_enabled': False})]
        today = date.today()
        n = 0
        for name, portfolio, extra in specs:
            p = NativeProject(name=name, prod_type_id=portfolio, **extra)
            db.session.add(p)
            db.session.flush()
            self.projects[name] = p.id
            env = NativeEnvironment(name='env', product_id=p.id)
            db.session.add(env)
            db.session.flush()
            t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='t', scan_date=today)
            db.session.add(t)
            db.session.flush()
            for sev in ('Critical', 'High', 'Medium', 'Low', 'High'):
                n += 1
                db.session.add(NativeFinding(
                    test_id=t.id, title=f'f{n}', severity=sev, date=today, active=n % 3 != 0, false_p=False,
                    duplicate=False, out_of_scope=False, risk_accepted=False,
                    sla_expiration_date=today - timedelta(days=2) if n % 2 else None))
        db.session.commit()

    def _projection(self, products, with_grade):
        out = []
        for p in products:
            row = {k: p['info'][k] for k in ('id', 'name', 'type', 'out_of_development')}
            if with_grade:
                row['grade'] = (p['stats']['grade'], p['stats']['grade_class'])
            out.append(row)
        return out

    def test_same_rows_order_and_fields_as_the_full_list(self):
        from services.findings_service import FindingsService
        fs = FindingsService(db.session)
        ids = list(self.projects.values())
        cases = [
            dict(),
            dict(excluded_types=['Research and Development']),
            dict(excluded_types=['Research and Development'], included_projects=['d-kept']),
            dict(product_ids=[self.projects['b-api'], self.projects['e-orphan']]),
            dict(product_ids=[]),
            dict(product_ids=ids, excluded_types=['Apps']),
        ]
        for kwargs in cases:
            for with_grade in (False, True):
                with self.subTest(kwargs=kwargs, with_grade=with_grade):
                    full = self._projection(fs.get_all_products(**kwargs), with_grade)
                    light = self._projection(fs.get_metrics_project_index(with_grade=with_grade, **kwargs),
                                             with_grade)
                    self.assertEqual(light, full)

    def test_an_empty_scope_is_nothing_and_none_is_everything(self):
        from services.findings_service import FindingsService
        fs = FindingsService(db.session)
        self.assertEqual(fs.get_metrics_project_index(product_ids=[]), [])
        self.assertEqual(len(fs.get_metrics_project_index(product_ids=None)), len(self.projects))

    def test_one_select(self):
        from services.findings_service import FindingsService
        fs = FindingsService(db.session)
        with self.app.test_request_context('/metrics/posture'):
            from services.settings_service import SettingsService
            SettingsService().get_many(list(FindingsService.GRADING_SETTING_DEFAULTS))
            result, selects = self._selects(lambda: fs.get_metrics_project_index(with_grade=True))
        self.assertEqual(len(result), len(self.projects))
        self.assertEqual(selects, 1)


class PrimaryOwnerNameTestCase(_Base):
    """`get_primary_owner_name()` names the owner `get_primary_contacts_for_project()` names."""

    def setUp(self):
        super().setUp()
        self.portfolio = NativeProduct(name='P')
        db.session.add(self.portfolio)
        db.session.flush()
        self.team = NativeTeam(name='T')
        self.team2 = NativeTeam(name='T2')
        db.session.add_all([self.team, self.team2])
        db.session.flush()
        self._user('dev-1', 'Dev One')
        self._user('own-direct', 'Direct Owner')
        self._user('own-mail', None)                    # no name: the e-mail's local part
        self._user('own-team', 'Team Owner')
        self._user('own-pteam', 'Portfolio Team Owner')
        self._user('bumped', 'Bumped To Owner')
        db.session.flush()
        self.n = 0

    def _project(self):
        self.n += 1
        p = NativeProject(name=f'p{self.n}', prod_type_id=self.portfolio.id)
        db.session.add(p)
        db.session.flush()
        return p.id

    def _assert_same(self, pid):
        from services.access_service import get_primary_contacts_for_project, get_primary_owner_name
        db.session.commit()
        db.session.expire_all()
        expected = get_primary_contacts_for_project(pid)['owner_name']
        db.session.expire_all()
        actual, selects = self._selects(lambda: get_primary_owner_name(pid))
        self.assertEqual(actual, expected)
        self.assertEqual(selects, 1)
        return actual

    def test_no_grant_is_unassigned(self):
        self.assertEqual(self._assert_same(self._project()), 'Unassigned')

    def test_a_developer_is_not_an_owner(self):
        pid = self._project()
        db.session.add(NativeProjectMember(product_id=pid, user_id='dev-1', access_level='developer'))
        self.assertEqual(self._assert_same(pid), 'Unassigned')

    def test_direct_owner(self):
        pid = self._project()
        db.session.add(NativeProjectMember(product_id=pid, user_id='dev-1', access_level='developer'))
        db.session.add(NativeProjectMember(product_id=pid, user_id='own-direct', access_level='owner'))
        self.assertEqual(self._assert_same(pid), 'Direct Owner')

    def test_owner_through_the_portfolio_named_by_email(self):
        pid = self._project()
        db.session.add(NativeProductMember(product_type_id=self.portfolio.id, user_id='own-mail',
                                           access_level='owner'))
        self.assertEqual(self._assert_same(pid), 'own-mail')

    def test_owner_through_a_project_team_and_a_portfolio_team(self):
        pid = self._project()
        db.session.add(NativeProjectTeam(product_id=pid, team_id=self.team.id, access_level='owner'))
        db.session.add(NativeTeamMember(team_id=self.team.id, user_id='own-team', role='member'))
        db.session.add(NativeProductTeam(product_type_id=self.portfolio.id, team_id=self.team2.id,
                                         access_level='owner'))
        db.session.add(NativeTeamMember(team_id=self.team2.id, user_id='own-pteam', role='member'))
        self.assertEqual(self._assert_same(pid), 'Team Owner')

    def test_portfolio_team_owner_alone(self):
        pid = self._project()
        db.session.add(NativeProductTeam(product_type_id=self.portfolio.id, team_id=self.team2.id,
                                         access_level='owner'))
        db.session.add(NativeTeamMember(team_id=self.team2.id, user_id='own-pteam', role='member'))
        self.assertEqual(self._assert_same(pid), 'Portfolio Team Owner')

    def test_a_user_bumped_to_owner_keeps_their_first_place(self):
        # Developer on the project first, owner through the portfolio team later: the highest level wins, and the
        # user keeps the place of their first grant, ahead of a portfolio-level owner.
        pid = self._project()
        db.session.add(NativeProjectMember(product_id=pid, user_id='bumped', access_level='developer'))
        db.session.add(NativeProductMember(product_type_id=self.portfolio.id, user_id='own-direct',
                                           access_level='owner'))
        db.session.add(NativeProductTeam(product_type_id=self.portfolio.id, team_id=self.team2.id,
                                         access_level='owner'))
        db.session.add(NativeTeamMember(team_id=self.team2.id, user_id='bumped', role='member'))
        self.assertEqual(self._assert_same(pid), 'Bumped To Owner')

    def test_an_owner_without_a_user_row_is_skipped(self):
        pid = self._project()
        db.session.add(NativeProjectMember(product_id=pid, user_id='ghost', access_level='owner'))
        db.session.add(NativeProductMember(product_type_id=self.portfolio.id, user_id='own-direct',
                                           access_level='owner'))
        self.assertEqual(self._assert_same(pid), 'Direct Owner')

    def test_a_project_without_a_portfolio(self):
        p = NativeProject(name='loose', prod_type_id=None)
        db.session.add(p)
        db.session.flush()
        db.session.add(NativeProductMember(product_type_id=self.portfolio.id, user_id='own-direct',
                                           access_level='owner'))
        self.assertEqual(self._assert_same(p.id), 'Unassigned')


class RequestAccessMapTestCase(_Base):
    """The access map a metrics page keeps is the map, for that user, until a grant changes."""

    def setUp(self):
        super().setUp()
        portfolio = NativeProduct(name='P')
        db.session.add(portfolio)
        db.session.flush()
        self.p1 = NativeProject(name='p1', prod_type_id=portfolio.id)
        self.p2 = NativeProject(name='p2', prod_type_id=portfolio.id)
        db.session.add_all([self.p1, self.p2])
        db.session.flush()
        self.dev = self._user('dev-a', 'Dev A')
        self.other = self._user('dev-b', 'Dev B')
        db.session.add(NativeProjectMember(product_id=self.p1.id, user_id='dev-a', access_level='developer'))
        db.session.commit()

    def test_kept_map_is_the_map_and_costs_nothing_the_second_time(self):
        from services.access_service import (get_user_project_access_map, remember_project_access_map,
                                             request_project_access_map)
        with self.app.test_request_context('/metrics/posture'):
            expected = get_user_project_access_map(self.dev)
            kept = remember_project_access_map(self.dev)
            self.assertEqual(kept, expected)
            again, selects = self._selects(lambda: request_project_access_map(self.dev))
            self.assertEqual(again, expected)
            self.assertEqual(selects, 0)
            # Another user is never answered from it.
            other, selects = self._selects(lambda: request_project_access_map(self.other))
            self.assertEqual(other, {})
            self.assertGreater(selects, 0)

    def test_nothing_is_kept_unless_a_page_asks(self):
        from services.access_service import request_project_access_map
        with self.app.test_request_context('/findings'):
            request_project_access_map(self.dev)
            _, selects = self._selects(lambda: request_project_access_map(self.dev))
            self.assertGreater(selects, 0)

    def test_a_grant_change_drops_the_kept_map(self):
        from services.access_service import remember_project_access_map, request_project_access_map
        with self.app.test_request_context('/metrics/posture'):
            self.assertEqual(set(remember_project_access_map(self.dev)), {self.p1.id})
            db.session.add(NativeProjectMember(product_id=self.p2.id, user_id='dev-a', access_level='viewer'))
            db.session.flush()
            self.assertEqual(set(request_project_access_map(self.dev)), {self.p1.id, self.p2.id})


class FoldedStatementsTestCase(_Base):
    """The statements MCON-07 folded stay one SELECT each."""

    def setUp(self):
        super().setUp()
        portfolio = NativeProduct(name='P')
        db.session.add(portfolio)
        db.session.flush()
        self.p1 = NativeProject(name='p1', prod_type_id=portfolio.id)
        db.session.add(self.p1)
        db.session.flush()
        token = ApiToken(name='ci', token_hash='0' * 64, token_prefix='sct_x')
        db.session.add(token)
        db.session.flush()
        now = _now().replace(minute=0, second=0, microsecond=0)
        rows = [dict(project_id=self.p1.id, api_token_id=token.id, api_token_prefix='sct_x', http_status=413,
                     error_code='too_large', occurrences=3),
                dict(project_id=self.p1.id, api_token_id=token.id, api_token_prefix='sct_x', http_status=400,
                     error_code='bad_request', occurrences=1),
                dict(project_id=None, product_name='ghost', project_name='ghost-api', api_token_prefix='legacy',
                     http_status=404, error_code='unknown_project', occurrences=2),
                dict(project_id=987654, api_token_prefix='legacy', http_status=400, error_code='bad_request',
                     occurrences=5)]
        for i, r in enumerate(rows):
            at = now - timedelta(hours=i + 1)
            db.session.add(UploadRejection(bucket_start=at, fingerprint=f'{i:064d}', first_at=at, last_at=at,
                                           api_version='v2', endpoint='import', detail=f'd{i}', **r))
        db.session.commit()
        self.pid = self.p1.id

    def test_upload_rejections_in_one_select(self):
        from services.upload_rejection_service import upload_rejections
        pid = self.pid
        result, selects = self._selects(lambda: upload_rejections(
            db.session, project_ids=[pid], days=7, include_unresolved=True))
        self.assertEqual(selects, 1, self.last_statements)
        self.assertEqual([(r['project_name'], r['count'], r['streams'], r['last'], r['last_detail'])
                          for r in result['by_project']], [('p1', 4, 1, '413 too_large', 'd0')])
        self.assertEqual([(r['name'], r['count'], r['top']) for r in result['by_token']],
                         [('ci', 4, '413 too_large'), ('API_KEY (legacy)', 2, '404 unknown_project')])
        self.assertEqual([(r['project_name'], r['count'], r['last']) for r in result['unresolved']],
                         [('ghost-api', 2, '404 unknown_project')])
        self.assertEqual(result['total'], 6)

    def test_upload_rejections_without_unresolved_rows(self):
        from services.upload_rejection_service import upload_rejections
        pid = self.pid
        result, selects = self._selects(lambda: upload_rejections(
            db.session, project_ids=[pid], days=7, include_unresolved=False))
        self.assertEqual(selects, 1, self.last_statements)
        self.assertEqual(result['unresolved'], [])
        self.assertEqual(result['total'], 4)

    def test_flow_and_mttr_are_one_select_each(self):
        from services.metrics_flow_service import compute_flow, compute_mttr
        end = date.today()
        start = end - timedelta(days=29)
        pid = self.pid
        with self.app.test_request_context('/metrics/flow'):
            compute_flow(db.session, start, end, project_ids=[pid])     # settings read once, then remembered
            _, selects = self._selects(lambda: compute_flow(db.session, start, end, project_ids=[pid]))
            self.assertEqual(selects, 1, self.last_statements)
            result, selects = self._selects(lambda: compute_mttr(db.session, start, end, project_ids=[pid]))
            self.assertEqual(selects, 1, self.last_statements)
        self.assertEqual(result['overall'], {'avg': None, 'median': None, 'p90': None, 'count': 0})


def _reference_access_map(user):
    """`get_user_project_access_map()` as it read before step 6: the project list, the two direct grants, the team
    ids and the two team grants, one query each, folded in this order."""
    rows = db.session.query(NativeProject.id, NativeProject.prod_type_id).all()
    projects_by_product = {}
    for pid, ptid in rows:
        projects_by_product.setdefault(ptid, []).append(pid)
    candidates = {pid: [] for pid, _ in rows}
    for m in db.session.query(NativeProjectMember).filter_by(user_id=user.id).all():
        if m.product_id in candidates:
            candidates[m.product_id].append(m.access_level)
    for m in db.session.query(NativeProductMember).filter_by(user_id=user.id).all():
        for pid in projects_by_product.get(m.product_type_id, []):
            candidates[pid].append(m.access_level)
    team_ids = [m.team_id for m in db.session.query(NativeTeamMember.team_id).filter_by(user_id=user.id).all()]
    if team_ids:
        for pt in db.session.query(NativeProjectTeam).filter(NativeProjectTeam.team_id.in_(team_ids)).all():
            if pt.product_id in candidates:
                candidates[pt.product_id].append(pt.access_level)
        for ptt in db.session.query(NativeProductTeam).filter(NativeProductTeam.team_id.in_(team_ids)).all():
            for pid in projects_by_product.get(ptt.product_type_id, []):
                candidates[pid].append(ptt.access_level)
    from services.access_service import _max_level
    return {pid: _max_level(c) for pid, c in candidates.items() if c}


def _reference_rising_risk(session, start_date, end_date, *, project_ids=None, severity=None, limit=5,
                           current=None, name_cache=None):
    """`rising_risk()` as it read before step 6: the project table for each window."""
    from services.metrics_flow_service import compute_flow_by_group
    sev = severity or ('Critical', 'High')
    span = (end_date - start_date).days + 1
    prev_end = start_date - timedelta(days=1)
    prev_start = prev_end - timedelta(days=span - 1)
    kw = dict(project_ids=project_ids, severity=sev, group_by='project', with_mttr=False, name_cache=name_cache)
    if current is None:
        current = compute_flow_by_group(session, start_date, end_date, **kw)
    current = {r['id']: r for r in current}
    previous = {r['id']: r for r in compute_flow_by_group(session, prev_start, prev_end, **kw)}
    out = []
    for pid, r in current.items():
        before = previous.get(pid, {}).get('new', 0)
        if r['new'] > before:
            out.append({'id': pid, 'name': r['name'], 'new': r['new'], 'previous': before,
                        'delta': r['new'] - before})
    out.sort(key=lambda r: (-r['delta'], -r['new'], r['name'].lower()))
    return out[:limit]


class FlowAndOperationsFoldsTestCase(_Base):
    """Step 6: Flow and Operations under 25. Each rewritten query against the code it replaced, or against counts
    worked out by hand on the same rows, and pinned to its number of SELECTs."""

    def setUp(self):
        super().setUp()
        from models.manual_scan import ManualScanJob, ManualScanTask
        from models.native import (NativeReviewCase, NativeRiskAcceptance, NativeRiskAcceptanceFinding,
                                   NativeNoFixAutoRA, NativeTestImport)
        for sev in ('Critical', 'High', 'Medium', 'Low'):
            if db.session.query(SLAInstanceConfig).filter_by(severity=sev).first() is None:
                db.session.add(SLAInstanceConfig(severity=sev, days=30, enabled=True))
        today = self.today = date.today()
        now = self.now = _now()
        P, P2 = NativeProduct(name='P'), NativeProduct(name='P2')
        db.session.add_all([P, P2])
        db.session.flush()
        self.p1 = NativeProject(name='p1', prod_type_id=P.id)
        self.p2 = NativeProject(name='p2', prod_type_id=P.id)
        self.p3 = NativeProject(name='p3', prod_type_id=P2.id)
        db.session.add_all([self.p1, self.p2, self.p3])
        db.session.flush()
        e1, e2, e3 = (NativeEnvironment(name='e', product_id=p.id) for p in (self.p1, self.p2, self.p3))
        db.session.add_all([e1, e2, e3])
        self.trivy = NativeScanTool(name='Trivy Scan', category='sca')
        self.semgrep = NativeScanTool(name='Semgrep Scan', category='sast')
        self.gitleaks = NativeScanTool(name='Gitleaks Scan', category='secret')
        db.session.add_all([self.trivy, self.semgrep, self.gitleaks, NativeScanTool(name='Idle Scan')])
        db.session.flush()
        self.e1 = e1

        def test(env, tool, title, days_ago):
            t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=title, scan_date=today - timedelta(days=days_ago))
            db.session.add(t)
            db.session.flush()
            return t

        def finding(t, severity, days_ago, **kw):
            fields = dict(test_id=t.id, title=f'{t.id}-{severity}-{days_ago}', severity=severity,
                          date=today - timedelta(days=days_ago), active=True, verified=False, false_p=False,
                          duplicate=False, out_of_scope=False, risk_accepted=False)
            fields.update(kw)
            f = NativeFinding(**fields)
            db.session.add(f)
            db.session.flush()
            return f

        # A stream's first test is onboarding; the second test of the same stream creates "new" findings. The current
        # window is the last 30 days, the previous one the 30 before it.
        t1, t2 = test(e1, self.trivy, 't', 70), test(e1, self.trivy, 't', 0)
        t3, t4 = test(e2, self.semgrep, 's', 70), test(e2, self.semgrep, 's', 0)
        t5, t6 = test(e3, self.trivy, 'x', 70), test(e3, self.trivy, 'x', 0)
        t7 = test(e1, self.gitleaks, 'g', 0)                      # no findings, one import: a tool seen by imports only
        self.fa = finding(t2, 'Critical', 3, sla_expiration_date=today - timedelta(days=2))
        self.fb = finding(t2, 'Critical', 5)
        self.fc = finding(t2, 'High', 40, sla_expiration_date=today - timedelta(days=33))
        finding(t2, 'Medium', 2)
        finding(t2, 'Critical', 45, duplicate=True)
        finding(t1, 'Critical', 3)                                # onboarding, never "new"
        self.fd = finding(t4, 'High', 35)
        finding(t4, 'High', 50)
        self.fe = finding(t4, 'Critical', 1)
        finding(t3, 'High', 2)
        finding(t5, 'Low', 10)
        self.fp3 = finding(t6, 'Critical', 4)
        for t, days_ago in ((t2, 1), (t4, 2), (t7, 1)):
            db.session.add(NativeTestImport(test_id=t.id, created=now - timedelta(days=days_ago), findings_new=1,
                                            status='ok'))
        # Grants of every kind: direct, portfolio, team on a project, team on a portfolio, and a user with several.
        self.users = {uid: self._user(uid) for uid in ('u-direct', 'u-portfolio', 'u-team', 'u-mixed', 'u-none')}
        t_one, t_two = NativeTeam(name='T1'), NativeTeam(name='T2')
        db.session.add_all([t_one, t_two])
        db.session.flush()
        db.session.add_all([
            NativeProjectMember(product_id=self.p1.id, user_id='u-direct', access_level='developer'),
            NativeProductMember(product_type_id=P.id, user_id='u-portfolio', access_level='owner'),
            NativeTeamMember(team_id=t_one.id, user_id='u-team', role='member'),
            NativeProjectTeam(product_id=self.p3.id, team_id=t_one.id, access_level='maintainer'),
            NativeProductTeam(product_type_id=P2.id, team_id=t_one.id, access_level='viewer'),
            NativeProjectMember(product_id=self.p1.id, user_id='u-mixed', access_level='viewer'),
            NativeProductMember(product_type_id=P.id, user_id='u-mixed', access_level='developer'),
            NativeTeamMember(team_id=t_two.id, user_id='u-mixed', role='member'),
            NativeProjectTeam(product_id=self.p1.id, team_id=t_two.id, access_level='owner'),
        ])
        # Review cases: open, overdue or not, resolved, and one out of the [p1, p2] scope.
        db.session.add_all([
            NativeReviewCase(finding_id=self.fa.id, product_id=self.p1.id, case_type='ai_needs_review', case_key='c1',
                             reason='r', due_date=today - timedelta(days=1)),
            NativeReviewCase(finding_id=self.fb.id, product_id=self.p1.id, case_type='ai_needs_review', case_key='c2',
                             reason='r', due_date=today + timedelta(days=1)),
            NativeReviewCase(finding_id=self.fc.id, product_id=self.p1.id, case_type='manual', case_key='c3', reason='r'),
            NativeReviewCase(finding_id=self.fd.id, product_id=self.p2.id, case_type='manual', case_key='c4', reason='r',
                             due_date=today - timedelta(days=3), status=NativeReviewCase.STATUS_RESOLVED),
            NativeReviewCase(finding_id=self.fp3.id, product_id=self.p3.id, case_type='manual', case_key='c5',
                             reason='r', due_date=today - timedelta(days=2)),
        ])
        # Risk acceptances: pending, active (expiring), expired, no-fix, and one out of scope.
        ras = {
            'pending': NativeRiskAcceptance(name='pending', status='pending', created_at=now - timedelta(days=10)),
            'active': NativeRiskAcceptance(name='active', status='approved', origin='auto_rule',
                                           expiration_date=today + timedelta(days=10)),
            'expired': NativeRiskAcceptance(name='expired', status='approved', origin='human',
                                            expiration_date=today - timedelta(days=1)),
            'no_fix': NativeRiskAcceptance(name='no fix', status='approved', origin='no_fix'),
            'other': NativeRiskAcceptance(name='other', status='pending', created_at=now - timedelta(days=30)),
        }
        db.session.add_all(ras.values())
        db.session.flush()
        self.ra_pending = ras['pending']
        for ra, findings in (('pending', [self.fa]), ('active', [self.fb, self.fe]), ('expired', [self.fd]),
                             ('no_fix', [self.fc]), ('other', [self.fp3])):
            for f in findings:
                db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ras[ra].id, finding_id=f.id))
        db.session.add_all([
            NativeNoFixAutoRA(finding_id=self.fa.id, ecosystem='pypi', package_name='a', installed_version='1',
                              status='active'),                                            # due: never checked
            NativeNoFixAutoRA(finding_id=self.fb.id, ecosystem='pypi', package_name='b', installed_version='1',
                              status='active', next_check_at=now + timedelta(days=3)),    # not due
            NativeNoFixAutoRA(finding_id=self.fe.id, ecosystem='npm', package_name='e', installed_version='1',
                              status='reopened'),                                          # not active
            NativeNoFixAutoRA(finding_id=self.fp3.id, ecosystem='npm', package_name='p', installed_version='1',
                              status='active'),                                            # due, out of scope
        ])
        # Manual scans: every job outcome inside the window, one outside it, one in another project.
        jobs = {}
        for key, status, days_ago, env, pid in (
                ('ok1', ManualScanJob.STATUS_SUCCEEDED, 2, e1, self.p1.id),
                ('ok2', ManualScanJob.STATUS_SUCCEEDED, 3, e1, self.p1.id),
                ('failed', ManualScanJob.STATUS_FAILED, 4, e1, self.p1.id),
                ('dead', ManualScanJob.STATUS_DEAD_LETTER, 5, e2, self.p2.id),
                ('timed_out', ManualScanJob.STATUS_TIMED_OUT, 6, e1, self.p1.id),
                ('cancelled', ManualScanJob.STATUS_CANCELLED, 7, e1, self.p1.id),
                ('running', ManualScanJob.STATUS_RUNNING, 0, e1, self.p1.id),
                ('old', ManualScanJob.STATUS_SUCCEEDED, 40, e1, self.p1.id),
                ('elsewhere', ManualScanJob.STATUS_FAILED, 1, e3, self.p3.id)):
            jobs[key] = ManualScanJob(environment_id=env.id, project_id=pid, ref='main', commit_sha=key,
                                      status=status, created_at=now - timedelta(days=days_ago))
        db.session.add_all(jobs.values())
        db.session.flush()
        db.session.add_all([
            ManualScanTask(job_id=jobs['ok1'].id, scanner='trivy', status=ManualScanTask.STATUS_SUCCEEDED),
            ManualScanTask(job_id=jobs['ok1'].id, scanner='gitleaks', status=ManualScanTask.STATUS_FAILED),
            ManualScanTask(job_id=jobs['failed'].id, scanner='trivy', status=ManualScanTask.STATUS_TIMED_OUT),
            ManualScanTask(job_id=jobs['running'].id, scanner='trivy', status=ManualScanTask.STATUS_RUNNING),
            ManualScanTask(job_id=jobs['old'].id, scanner='trivy', status=ManualScanTask.STATUS_SUCCEEDED),
            ManualScanTask(job_id=jobs['elsewhere'].id, scanner='semgrep', status=ManualScanTask.STATUS_FAILED),
        ])
        db.session.commit()
        # Plain ids: an expired attribute read inside a measured call would count as a SELECT of its own.
        self.p1_id, self.p2_id, self.p3_id = self.p1.id, self.p2.id, self.p3.id
        self.scope = [self.p1_id, self.p2_id]

    def _only(self, table):
        return [s for s in self.last_statements if table in s]

    # -- the sidebar badge's access map, every page ------------------------------------------------------------

    def test_access_map_is_the_four_loops_map_in_one_select(self):
        from types import SimpleNamespace
        from services.access_service import get_user_project_access_map
        expected_by_user = {
            'u-direct': {self.p1_id: 'developer'},
            'u-portfolio': {self.p1_id: 'owner', self.p2_id: 'owner'},
            'u-team': {self.p3_id: 'maintainer'},
            'u-mixed': {self.p1_id: 'owner', self.p2_id: 'developer'},
            'u-none': {},
        }
        for uid in self.users:
            user = SimpleNamespace(id=uid, is_authenticated=True)     # what the map reads of a user
            reference = _reference_access_map(user)
            self.assertEqual(reference, expected_by_user[uid], uid)
            db.session.expunge_all()
            actual, selects = self._selects(lambda: get_user_project_access_map(user))
            self.assertEqual(actual, reference, uid)
            self.assertEqual(list(actual), sorted(actual), 'project id order')
            self.assertEqual(selects, 1, (uid, self.last_statements))

    # -- Flow ---------------------------------------------------------------------------------------------------

    def _window(self):
        end = self.today
        return end - timedelta(days=29), end

    def test_rising_risk_equals_the_two_window_table_rows(self):
        from services.metrics_flow_service import compute_flow_by_group, rising_risk
        start, end = self._window()
        with self.app.test_request_context('/metrics/flow'):
            cases = [dict(project_ids=None, severity=None), dict(project_ids=self.scope, severity=None),
                     dict(project_ids=[self.p3_id], severity=None), dict(project_ids=None, severity='Critical'),
                     dict(project_ids=None, severity='Low'), dict(project_ids=[], severity=None)]
            for kw in cases:
                reference = _reference_rising_risk(db.session, start, end, **kw)
                # The page's table fills the name cache first; Rising risk then costs one statement.
                names = {}
                compute_flow_by_group(db.session, start, end, project_ids=kw['project_ids'],
                                      severity=kw['severity'], name_cache=names)
                actual, selects = self._selects(lambda: rising_risk(db.session, start, end, name_cache=names, **kw))
                self.assertEqual(actual, reference, kw)
                self.assertEqual(selects, 0 if kw['project_ids'] == [] else 1, (kw, self.last_statements))
                # Without a cache the names are read as before; the rows are the same.
                actual, selects = self._selects(lambda: rising_risk(db.session, start, end, **kw))
                self.assertEqual(actual, reference, kw)
                self.assertLessEqual(selects, 2)
            # With a severity chosen the table's rows are handed over: only the previous window is read.
            rows = compute_flow_by_group(db.session, start, end, severity='Critical', group_by='project')
            reference = _reference_rising_risk(db.session, start, end, severity='Critical', current=rows)
            actual, selects = self._selects(lambda: rising_risk(db.session, start, end, severity='Critical',
                                                                current=rows))
            self.assertEqual(actual, reference)
            self.assertEqual(selects, 1, self.last_statements)
            # The data does rise: p1 (2 new Critical/High against 1) and p3 (1 against 0) in the default view.
            default = rising_risk(db.session, start, end)
            self.assertEqual([(r['name'], r['new'], r['previous'], r['delta']) for r in default],
                             [('p1', 2, 1, 1), ('p3', 1, 0, 1)])

    def test_sla_outcomes_with_a_read_watermark_are_the_same_and_read_it_once(self):
        from services.metrics_flow_service import (compute_flow, compute_mttr, compute_sla_outcomes,
                                                   compute_period_comparison, freeze_sla_outcomes, read_sla_watermark)
        start, end = self._window()
        kw = dict(project_ids=self.scope)
        with self.app.test_request_context('/metrics/flow'):
            for phase in ('before the first freeze', 'after a freeze'):
                db.session.expunge_all()
                plain, _ = self._selects(lambda: compute_sla_outcomes(db.session, start, end, **kw))
                self.assertEqual(len(self._only('n_sla_outcome_watermark')), 1, phase)
                db.session.expunge_all()
                watermark = read_sla_watermark(db.session)
                passed, _ = self._selects(lambda: compute_sla_outcomes(db.session, start, end, watermark=watermark, **kw))
                self.assertEqual(self._only('n_sla_outcome_watermark'), [], phase)
                self.assertEqual(passed, plain, phase)
                current = {'flow': compute_flow(db.session, start, end, **kw),
                           'mttr': compute_mttr(db.session, start, end, **kw), 'sla': plain}
                db.session.expunge_all()
                comparison, _ = self._selects(lambda: compute_period_comparison(db.session, start, end, current=current, **kw))
                self.assertEqual(len(self._only('n_sla_outcome_watermark')), 1, phase)
                db.session.expunge_all()
                with_watermark, _ = self._selects(lambda: compute_period_comparison(
                    db.session, start, end, current=current, watermark=watermark, **kw))
                self.assertEqual(self._only('n_sla_outcome_watermark'), [], phase)
                self.assertEqual(with_watermark, comparison, phase)
                freeze_sla_outcomes(db.session)
            self.assertIsNotNone(read_sla_watermark(db.session))
            self.assertEqual(plain['overall']['due'], 1)      # fa's deadline, in the window; fc's is in the previous one

    # -- governance (Flow and Operations) -------------------------------------------------------------------------

    def test_governance_metrics_in_one_select(self):
        from services.findings_service import FindingsService
        service = FindingsService(db.session)
        result, selects = self._selects(lambda: service.get_governance_metrics(product_ids=self.scope))
        self.assertEqual(selects, 1, self.last_statements)
        self.assertEqual(result, {
            'pending_containers': 1, 'pending_findings': 1, 'oldest_pending_age_days': 10,
            'active_containers': 2, 'active_findings': 3,
            'expiring_containers': 1, 'expiring_findings': 2,
            'expired_containers': 1, 'expired_findings': 1,
            'origin': {'human': {'containers': 0, 'findings': 0},
                       'auto_rule': {'containers': 1, 'findings': 2},
                       'no_fix': {'containers': 1, 'findings': 1}},
            'no_fix_recheck_due': 1,
        })
        other, selects = self._selects(lambda: service.get_governance_metrics(product_ids=[self.p3_id]))
        self.assertEqual(selects, 1)
        self.assertEqual((other['pending_containers'], other['active_containers'], other['no_fix_recheck_due']),
                         (1, 0, 1))
        nothing, selects = self._selects(lambda: service.get_governance_metrics(product_ids=[]))
        self.assertEqual((selects, nothing['no_fix_recheck_due'], nothing['pending_containers']), (0, 0, 0))
        # A scope with no acceptance at all still answers the recheck count (the row is there even with no RA rows).
        everything, _ = self._selects(lambda: service.get_governance_metrics(product_ids=None))
        self.assertEqual((everything['pending_containers'], everything['no_fix_recheck_due']), (2, 2))

    # -- Operations ------------------------------------------------------------------------------------------------

    def test_queues_in_two_selects(self):
        from services.metrics_operations_service import compute_queues
        from utils.helpers import calculate_age
        with self.app.test_request_context('/metrics/operations'):
            result, selects = self._selects(lambda: compute_queues(db.session, project_ids=self.scope))
        self.assertEqual(selects, 2, self.last_statements)
        # Triage: the nine open, unverified, non-duplicate findings of p1 and p2; ages 3,5,40,2,3,35,50,1,2.
        self.assertEqual(result['triage'], {'count': 9, 'avg_age': 15.7, 'oldest_age': 50})
        self.assertEqual(result['pending_ra'], {'count': 1, 'oldest_age': calculate_age(self.ra_pending.created_at)})
        self.assertEqual(result['review_cases'], {'total': 3, 'overdue': 1,
                                                  'by_type': {'ai_needs_review': 2, 'manual': 1}})
        empty, selects = self._selects(lambda: compute_queues(db.session, project_ids=[]))
        self.assertEqual((selects, empty['triage']['count'], empty['pending_ra']['count']), (0, 0, 0))

    def test_review_queue_summary_in_one_select(self):
        from services.review_case_service import queue_summary
        result, selects = self._selects(lambda: queue_summary(db.session, product_ids=None))
        self.assertEqual(selects, 1, self.last_statements)
        self.assertEqual(result, {'total': 4, 'overdue': 2, 'by_type': {'ai_needs_review': 2, 'manual': 2}})
        result, selects = self._selects(lambda: queue_summary(db.session, product_ids=[self.p2_id]))
        self.assertEqual((selects, result), (1, {'total': 0, 'overdue': 0, 'by_type': {}}))

    def test_scan_execution_health_in_one_select(self):
        from services.coverage_service import get_scan_execution_health_metrics
        result, selects = self._selects(lambda: get_scan_execution_health_metrics(
            db.session, product_ids=self.scope, days=30, raise_errors=True))
        self.assertEqual(selects, 1, self.last_statements)
        self.assertEqual({k: result[k] for k in ('total_jobs', 'terminal_jobs', 'succeeded', 'partial_success', 'failed',
                                                 'timed_out', 'cancelled', 'active', 'success_rate', 'display_rate',
                                                 'display_ratio')},
                         {'total_jobs': 7, 'terminal_jobs': 6, 'succeeded': 2, 'partial_success': 0, 'failed': 2,
                          'timed_out': 1, 'cancelled': 1, 'active': 1, 'success_rate': 33.3, 'display_rate': '33.3%',
                          'display_ratio': '2/6'})
        self.assertEqual(result['by_scanner'], [
            {'scanner': 'gitleaks', 'total': 1, 'succeeded': 0, 'failed': 1, 'timed_out': 0, 'active': 0},
            {'scanner': 'trivy', 'total': 3, 'succeeded': 1, 'failed': 0, 'timed_out': 1, 'active': 1}])
        alone, _ = self._selects(lambda: get_scan_execution_health_metrics(db.session, product_ids=[self.p2_id],
                                                                           days=30, raise_errors=True))
        self.assertEqual((alone['total_jobs'], alone['failed'], alone['by_scanner']), (1, 1, []))

    def test_parser_health_compute_names_every_tool_without_its_own_lookup(self):
        from services import parser_health_service
        result, selects = self._selects(lambda: parser_health_service.compute(db.session))
        self.assertEqual(selects, 4, self.last_statements)
        self.assertEqual(self._only('n_scan_tool'), [s for s in self.last_statements if 'JOIN n_scan_tool' in s])
        by_name = {s['name']: s for s in result['scanners']}
        # Seen by findings (Trivy, Semgrep), by imports only (Gitleaks); a tool with nothing is not a row.
        self.assertEqual(set(by_name), {'Trivy Scan', 'Semgrep Scan', 'Gitleaks Scan'})
        self.assertEqual({n: (s['tool_id'], s['category'], s['open'], s['imports']) for n, s in by_name.items()},
                         {'Trivy Scan': (self.trivy.id, 'sca', 7, 1), 'Semgrep Scan': (self.semgrep.id, 'sast', 4, 1),
                          'Gitleaks Scan': (self.gitleaks.id, 'secret', 0, 1)})


if __name__ == '__main__':
    unittest.main()
