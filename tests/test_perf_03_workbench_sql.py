"""PERF-03: the findings workbench's SELECT reductions answer exactly what the code they replaced answered.

Each reduction is compared with the call it stands in for:

* `SLAService.get_sla_policies` against `get_sla_policy`, pair by pair, over project / portfolio / instance overrides,
  disabled policies, a severity nobody configured, a project without a portfolio and a project that does not exist;
* `ActionCapabilityService.prefetch_project_exclusions` against `is_project_excluded`'s own verdict;
* the kept access map against a fresh read, and it must not outlive its request;
* the workbench's scope, row and "select all" decisions against the formulas they replaced, which read
  `get_all_product_access_levels`; the list total it now takes from the KPI strip against its own COUNT; the KPI
  strip's breach number, now a column of its query, against the `breached_only` COUNT it replaced;
* `get_all_findings(with_source=False)` against the default call: the same rows, without the two fields it skips.

The page-level evidence (rendered HTML before and after, every role x tab x filter) is in
internal review evidence PERF-03; the SELECT budget is pinned by tests/test_workbench_sql_budget.py.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from werkzeug.datastructures import MultiDict

from tests import pg_support
from tests import sql_counter
from app import create_app
from models import db, User, SystemSetting
from models.dashboard import FindingClassification
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool, NativeFinding,
    NativeProjectMember, NativeProductMember, NativeProjectTeam, NativeProductTeam, NativeTeam, NativeTeamMember,
    NativeNoFixAutoRA, SLAInstanceConfig, SLAProductConfig, SLAProjectConfig,
)


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _selects(self, fn):
        """(result, SELECT count) of `fn()`."""
        with sql_counter.statements(db.engine, kinds=('select', 'with')) as statements:
            result = fn()
        return result, len(statements)

    def _user(self, uid, role='developer'):
        u = User(id=uid, name=uid, email=f'{uid}@perf03.test')
        u.role = role
        db.session.add(u)
        return u


class SlaPoliciesTestCase(_Base):

    def setUp(self):
        super().setUp()
        db.session.query(SLAInstanceConfig).delete()
        db.session.add_all([SLAInstanceConfig(severity='Critical', days=30, enabled=True),
                            SLAInstanceConfig(severity='High', days=60, enabled=True),
                            SLAInstanceConfig(severity='Medium', days=90, enabled=False)])
        with_overrides, plain = NativeProduct(name='A'), NativeProduct(name='B')
        db.session.add_all([with_overrides, plain])
        db.session.flush()
        db.session.add_all([SLAProductConfig(product_type_id=with_overrides.id, severity='High', days=10, enabled=True),
                            SLAProductConfig(product_type_id=with_overrides.id, severity='Medium', days=20,
                                             enabled=False),
                            SLAProductConfig(product_type_id=with_overrides.id, severity='Low', days=40,
                                             enabled=True)])
        p1 = NativeProject(name='p1', prod_type_id=with_overrides.id)
        p2 = NativeProject(name='p2', prod_type_id=with_overrides.id)
        p3 = NativeProject(name='p3', prod_type_id=plain.id)
        p4 = NativeProject(name='p4', prod_type_id=None)
        db.session.add_all([p1, p2, p3, p4])
        db.session.flush()
        db.session.add_all([SLAProjectConfig(product_id=p1.id, severity='Critical', days=7, enabled=True),
                            SLAProjectConfig(product_id=p1.id, severity='Low', days=5, enabled=False),
                            SLAProjectConfig(product_id=p4.id, severity='High', days=3, enabled=True)])
        db.session.commit()
        self.project_ids = [p1.id, p2.id, p3.id, p4.id, 987654]
        db.session.remove()

    def test_every_pair_resolves_as_get_sla_policy_does(self):
        from services.sla_service import SLAService
        severities = ('Critical', 'High', 'Medium', 'Low', 'Info', 'critical')
        pairs = {(pid, sev) for pid in self.project_ids for sev in severities}
        expected = {(pid, sev): SLAService.get_sla_policy(sev, pid) for pid, sev in pairs}
        db.session.remove()
        got, selects = self._selects(lambda: SLAService.get_sla_policies(pairs))
        self.assertEqual(got, expected)
        self.assertEqual(selects, 1)
        # Every branch is in the comparison: project, portfolio and instance answers, disabled ones and unknown.
        sources = {(p['source'], p['state']) for p in expected.values()}
        for case in (('project', 'enabled'), ('project', 'disabled'), ('portfolio', 'enabled'),
                     ('portfolio', 'disabled'), ('instance', 'enabled'), ('instance', 'disabled'), (None, 'unknown')):
            self.assertIn(case, sources)

    def test_no_pairs_cost_nothing(self):
        from services.sla_service import SLAService
        got, selects = self._selects(lambda: SLAService.get_sla_policies([]))
        self.assertEqual((got, selects), ({}, 0))


class ExclusionPrefetchTestCase(_Base):

    def setUp(self):
        super().setUp()
        rnd, normal = NativeProduct(name='Research and Development'), NativeProduct(name='Platform')
        db.session.add_all([rnd, normal])
        db.session.flush()
        self.kept = NativeProject(name='platform-api', prod_type_id=normal.id)
        self.excluded = NativeProject(name='rnd-lab', prod_type_id=rnd.id)
        self.included = NativeProject(name='rnd-included', prod_type_id=rnd.id)
        self.orphan = NativeProject(name='no-portfolio', prod_type_id=None)
        db.session.add_all([self.kept, self.excluded, self.included, self.orphan])
        db.session.query(SystemSetting).filter(SystemSetting.key.in_(['EXCLUDED_TYPES', 'INCLUDED_PROJECTS'])).delete(
            synchronize_session=False)
        db.session.add_all([SystemSetting(key='EXCLUDED_TYPES', value='Research and Development'),
                            SystemSetting(key='INCLUDED_PROJECTS', value='rnd-included')])
        db.session.commit()
        self.ids = [self.kept.id, self.excluded.id, self.included.id, self.orphan.id]
        db.session.remove()

    def test_prefetched_verdicts_are_the_per_project_verdicts(self):
        from services.action_capability_service import ActionCapabilityService
        with self.app.test_request_context('/findings'):
            expected = {pid: ActionCapabilityService.is_project_excluded(db.session, pid) for pid in self.ids}
        self.assertEqual(expected, {self.ids[0]: False, self.ids[1]: True, self.ids[2]: False, self.ids[3]: False})
        db.session.remove()
        with self.app.test_request_context('/findings'):
            _, selects = self._selects(
                lambda: ActionCapabilityService.prefetch_project_exclusions(db.session, self.ids + [987654]))
            self.assertLessEqual(selects, 3)        # the projects, and the two settings when nothing read them yet
            got, selects = self._selects(
                lambda: {pid: ActionCapabilityService.is_project_excluded(db.session, pid) for pid in self.ids})
            self.assertEqual(got, expected)
            self.assertEqual(selects, 0)
            # A project that does not exist is left to is_project_excluded, which answers it as before.
            self.assertFalse(ActionCapabilityService.is_project_excluded(db.session, 987654))

    def test_outside_a_request_nothing_is_read(self):
        from services.action_capability_service import ActionCapabilityService
        _, selects = self._selects(lambda: ActionCapabilityService.prefetch_project_exclusions(db.session, self.ids))
        self.assertEqual(selects, 0)


class AccessMapMemoTestCase(_Base):

    def setUp(self):
        super().setUp()
        portfolio = NativeProduct(name='P')
        db.session.add(portfolio)
        db.session.flush()
        self.p1 = NativeProject(name='p1', prod_type_id=portfolio.id)
        self.p2 = NativeProject(name='p2', prod_type_id=portfolio.id)
        db.session.add_all([self.p1, self.p2])
        db.session.flush()
        self.dev = self._user('dev-a')
        db.session.add(NativeProjectMember(product_id=self.p1.id, user_id='dev-a', access_level='developer'))
        db.session.commit()

    def test_a_kept_map_does_not_outlive_its_request(self):
        """Two requests in one app context (as a test or a CLI command runs them): a grant written between them,
        outside any request, must reach the second one."""
        from services.access_service import remember_project_access_map, request_project_access_map
        with self.app.test_request_context('/findings'):
            self.assertEqual(set(remember_project_access_map(self.dev)), {self.p1.id})
        db.session.add(NativeProjectMember(product_id=self.p2.id, user_id='dev-a', access_level='viewer'))
        db.session.commit()
        with self.app.test_request_context('/findings'):
            self.assertEqual(set(request_project_access_map(self.dev)), {self.p1.id, self.p2.id})


class WorkbenchEquivalenceTestCase(_Base):
    """The workbench's decisions, computed the PERF-03 way, against the formulas they replaced."""

    def setUp(self):
        super().setUp()
        rnd, a, b = NativeProduct(name='Research and Development'), NativeProduct(name='A'), NativeProduct(name='B')
        tool = NativeScanTool(name='Trivy Scan')
        team = NativeTeam(name='T')
        db.session.add_all([rnd, a, b, tool, team])
        db.session.flush()
        names = ('direct-maintainer', 'team-owner', 'portfolio-a-1', 'portfolio-a-2', 'direct-viewer', 'rnd-dev',
                 'unrelated', 'team-portfolio-b')
        types = (a.id, a.id, a.id, a.id, b.id, rnd.id, b.id, b.id)
        self.projects = {}
        for name, type_id in zip(names, types):
            p = NativeProject(name=name, prod_type_id=type_id)
            db.session.add(p)
            db.session.flush()
            self.projects[name] = p.id
            env = NativeEnvironment(name='env', product_id=p.id)
            db.session.add(env)
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='t', scan_date=date.today())
            db.session.add(test)
            db.session.flush()
            for i in range(4):
                db.session.add(NativeFinding(
                    test_id=test.id, title=f'{name}-{i}', severity=('Critical', 'High', 'Medium', 'Low')[i],
                    date=date.today() - timedelta(days=i * 3 + len(name)), active=(i != 3), mitigated=None,
                    false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                    priority=100 * i + len(name), component_name=f'pkg{i}',
                    sla_expiration_date=date.today() + timedelta(days=(-5 if i % 2 == 0 else 5))))
        for sev in ('Critical', 'High', 'Medium', 'Low'):
            if db.session.query(SLAInstanceConfig).filter_by(severity=sev).first() is None:
                db.session.add(SLAInstanceConfig(severity=sev, days=30, enabled=sev != 'Medium'))
        # The excluded portfolio is named by the setting; no name is a code default (DASH-01).
        db.session.merge(SystemSetting(key='EXCLUDED_TYPES', value='Research and Development'))
        self._user('wb-admin', 'admin')
        self._user('wb-dev')
        self._user('wb-nogrant')
        # Ids, not objects: every comparison starts from an empty session, and the user is loaded inside it.
        self.admin, self.dev, self.nogrant = 'wb-admin', 'wb-dev', 'wb-nogrant'
        db.session.add_all([
            NativeProjectMember(product_id=self.projects['direct-maintainer'], user_id='wb-dev',
                                access_level='maintainer'),
            NativeProjectMember(product_id=self.projects['direct-viewer'], user_id='wb-dev', access_level='viewer'),
            NativeProjectMember(product_id=self.projects['rnd-dev'], user_id='wb-dev', access_level='developer'),
            NativeProductMember(product_type_id=a.id, user_id='wb-dev', access_level='developer'),
            NativeTeamMember(team_id=team.id, user_id='wb-dev', role='member'),
            NativeProjectTeam(product_id=self.projects['team-owner'], team_id=team.id, access_level='owner'),
            NativeProductTeam(product_type_id=b.id, team_id=team.id, access_level='developer'),
        ])
        db.session.commit()
        db.session.remove()

    def _old_decisions(self, scope, args, user_id):
        """The scope and bulk decisions as build_workbench_context made them before PERF-03."""
        from routes.dashboard import read_finding_filters
        from services.access_service import get_all_product_access_levels, get_user_project_access_map
        from services.action_capability_service import ActionCapabilityService
        with self.app.test_request_context('/findings'):
            user = db.session.get(User, user_id)
            filters = read_finding_filters(MultiDict(args), user)
            is_privileged = user.role in ('admin', 'sec_admin')
            if scope == 'triage':
                scope_ids = None if is_privileged else [
                    pid for pid, lvl in get_all_product_access_levels(user).items() if lvl in ('maintainer', 'owner')]
            elif scope == 'my_queue':
                scope_ids = list(get_user_project_access_map(user).keys()) or []
            else:
                scope_ids = None
            if scope_ids is not None:
                preset_ids = filters.get('product_ids')
                filters['product_ids'] = ([pid for pid in scope_ids if pid in set(preset_ids)]
                                          if preset_ids is not None else list(scope_ids))
            access_map = get_all_product_access_levels(user) if not is_privileged else {}
            service = self.app.config['DOJO_SERVICE']
            raw, total = service.get_all_findings(page=1, per_page=50, **filters)
            decisions = {pid: bool(ActionCapabilityService.can_bulk_action(
                db.session, user, [pid], 'false_positive', access_map=access_map))
                for pid in {f['product_id'] for f in raw}}
            if is_privileged:
                select_all = True
            else:
                scoped = ([filters['product_id']] if filters.get('product_id')
                          else list(filters.get('product_ids') or []))
                select_all = bool(scoped) and bool(ActionCapabilityService.can_bulk_action(
                    db.session, user, scoped, 'false_positive', access_map=access_map))
            # METRICS-ALLTIME (67f9e7e8): a list that asks for closed findings offers a checkbox only on an open one.
            closed_view = bool(filters.get('closed')) or filters.get('status') == 'all'
            if closed_view:
                from services.finding_ledger_service import awaiting_fix_ids, state_of
                awaiting = awaiting_fix_ids(db.session, [f['id'] for f in raw if f.get('risk_accepted')])
                can = {f['id']: decisions[f['product_id']] and state_of(f, f['id'] in awaiting) == 'open' for f in raw}
                # ... and "Select all N matching" is not offered on a list that is not only open findings.
                if filters.get('closed') != 'open':
                    select_all = False
            else:
                can = {f['id']: decisions[f['product_id']] for f in raw}
            return {'scope_ids': sorted(scope_ids) if scope_ids is not None else None,
                    'rows': [(f['id'], can[f['id']]) for f in raw], 'total': total,
                    'select_all': select_all}

    def _new_decisions(self, scope, args, user_id):
        from routes.dashboard import build_workbench_context, _workbench_scope_product_ids
        with self.app.test_request_context('/findings'):
            user = db.session.get(User, user_id)
            ctx = build_workbench_context(scope, MultiDict(args), user, self.app.config['DOJO_SERVICE'])
            scope_ids = _workbench_scope_product_ids(scope, user)
            return {'scope_ids': sorted(scope_ids) if scope_ids is not None else None,
                    'rows': [(f['id'], f['can_bulk']) for f in ctx['findings_raw']], 'total': ctx['total_count'],
                    'select_all': ctx['can_select_all_matching']}

    def test_scope_rows_select_all_and_total_are_unchanged(self):
        cases = [{}, {'severity': 'High'}, {'product_id': self.projects['direct-maintainer']},
                 {'product_id': self.projects['rnd-dev']}, {'product_id': self.projects['unrelated']},
                 {'type': 'A'}, {'preset': 'assigned_to_me'}, {'status': 'all', 'sort': 'age'}, {'sort': 'age'},
                 {'false_p': 'true'}]
        compared = 0
        for user in (self.admin, self.dev, self.nogrant):
            for scope in ('all', 'triage', 'my_queue'):
                for args in cases:
                    db.session.remove()
                    old = self._old_decisions(scope, args, user)
                    db.session.remove()
                    new = self._new_decisions(scope, args, user)
                    self.assertEqual(new, old, f'{user} {scope} {args}')
                    compared += 1
        self.assertEqual(compared, 90)
        # The data reaches each branch: rows a developer may change, rows they only read, an excluded project.
        mixed = self._new_decisions('all', {}, self.dev)
        self.assertEqual({flag for _id, flag in mixed['rows']}, {True, False})
        self.assertFalse(self._new_decisions('all', {'product_id': self.projects['rnd-dev']}, self.dev)['select_all'])
        self.assertTrue(self._new_decisions('triage', {}, self.dev)['select_all'])
        self.assertEqual(self._new_decisions('triage', {}, self.nogrant)['scope_ids'], [])

    def test_breach_count_in_the_kpi_query_is_the_breached_filter_count(self):
        """The KPI strip's SLA-breach number, now a column of the counts query, against the COUNT it replaced."""
        from routes.dashboard import read_finding_filters
        service = self.app.config['DOJO_SERVICE']
        cases = [{}, {'severity': 'Critical'}, {'severity': 'Medium'}, {'product_id': self.projects['team-owner']},
                 {'type': 'A'}, {'preset': 'sla_breached'}, {'status': 'all'}, {'q': 'pkg0'}, {'preset': 'exploitable'}]
        seen = set()
        for args in cases:
            with self.app.test_request_context('/findings'):
                filters = read_finding_filters(MultiDict(args), db.session.get(User, self.admin))
                counts = service.get_finding_counts(**filters)
                expected = service.count_findings(**dict(filters, breached_only=True))
                self.assertEqual(counts['sla_breached'], expected, args)
                self.assertEqual(counts['total'], service.count_findings(**filters), args)
                seen.add(expected > 0)
        self.assertEqual(seen, {True, False})

    def test_triage_scope_is_maintainer_and_owner_grants_only(self):
        from routes.dashboard import _workbench_scope_product_ids
        with self.app.test_request_context('/triage'):
            def scope(uid):
                return _workbench_scope_product_ids('triage', db.session.get(User, uid))
            self.assertEqual(sorted(scope(self.dev)),
                             sorted([self.projects['direct-maintainer'], self.projects['team-owner']]))
            self.assertIsNone(scope(self.admin))
            self.assertEqual(scope(self.nogrant), [])


class WithSourceTestCase(_Base):

    def setUp(self):
        super().setUp()
        portfolio, tool = NativeProduct(name='P'), NativeScanTool(name='Trivy Scan')
        db.session.add_all([portfolio, tool])
        db.session.flush()
        project = NativeProject(name='p', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='env', product_id=project.id)
        db.session.add(env)
        db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='t', scan_date=date.today())
        db.session.add(test)
        db.session.flush()
        findings = [NativeFinding(test_id=test.id, title=f'f{i}', severity='High', date=date.today(), active=True,
                                  false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                                  priority=i, component_name='lib', component_version='1.0') for i in range(5)]
        db.session.add_all(findings)
        db.session.flush()
        db.session.add(FindingClassification(finding_id=findings[0].id, source_type='os'))
        db.session.add(NativeNoFixAutoRA(finding_id=findings[1].id, ecosystem='npm', package_name='lib',
                                         installed_version='1.0', status='active'))
        db.session.commit()
        db.session.remove()

    def test_same_rows_without_the_two_skipped_fields(self):
        service = self.app.config['DOJO_SERVICE']
        full, full_total = service.get_all_findings(page=1, per_page=50)
        db.session.remove()
        (light, light_total), light_selects = self._selects(
            lambda: service.get_all_findings(page=1, per_page=50, with_source=False))
        db.session.remove()
        _, full_selects = self._selects(lambda: service.get_all_findings(page=1, per_page=50))
        self.assertEqual(light_total, full_total)
        self.assertEqual(full_selects - light_selects, 2)
        self.assertIn('os', {r['source'] for r in full})
        self.assertTrue(any(r['no_fix_auto_ra'] is not None for r in full))
        strip = ('source', 'no_fix_auto_ra')
        self.assertEqual([{k: v for k, v in r.items() if k not in strip} for r in light],
                         [{k: v for k, v in r.items() if k not in strip} for r in full])
        self.assertEqual({(r['source'], r['no_fix_auto_ra']) for r in light}, {(None, None)})

    def test_a_known_total_skips_the_count(self):
        service = self.app.config['DOJO_SERVICE']
        db.session.remove()
        (_rows, total), counted = self._selects(lambda: service.get_all_findings(page=1, per_page=2))
        db.session.remove()
        (_rows, given), skipped = self._selects(lambda: service.get_all_findings(page=1, per_page=2, known_total=total))
        self.assertEqual(given, total)
        self.assertEqual(counted - skipped, 1)


if __name__ == '__main__':
    unittest.main()
