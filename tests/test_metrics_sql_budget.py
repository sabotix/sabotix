"""MCON-06: the SQL budget of the three consolidated metrics pages.

Posture, Flow and Operations replaced five tabs (MCON-05). MET-08 set the budget
for such a page at 25 SELECTs per load and measured the old tabs at 44-61; MCON-05
measured the new pages and left the item open. This file closes it in the only way
the numbers allow:

* the number of SELECTs per page load is pinned per page, so a page that gets
  heavier fails here instead of in production;
* the number must not grow with the amount of data (an N+1 would): the same
  requests are measured on a small and on a larger dataset of the same shape,
  for an admin and for a user who sees a few projects, global and project-scoped;
* the 25 target itself is one test per page. Every page meets it in every role and scope since MCON-07 step 6
  (Posture 17, Flow 22, Operations 23 at most; see internal plan MCON-07).

Counts are taken without the application cache (`CACHE=None`) and without an
enclosing app context, so every request starts with an empty identity map and an
empty cache: the strict, repeatable upper bound. Production caches branding and a
few lists, which only lowers these numbers.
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
from models import db, User, ProjectMapping
from models.dashboard import SyncSnapshot, ProductSnapshot, UploadRejection
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool, NativeFinding,
    NativeFindingLifecycleEvent, NativeProjectMember, NativeProjectTeam, NativeTeam, NativeTeamMember,
    NativeAppUser, NativeTestImport, NativeRiskAcceptance, NativeRiskAcceptanceFinding,
    NativeReviewCase, NativeVulnIntel, SLAInstanceConfig,
)

#: MET-08's budget: SELECT statements per page load.
TARGET = 25

PAGES = ('posture', 'flow', 'operations')

#: The most SELECTs a page may issue in this file's dataset, over every role and scope measured. Each ceiling is the
#: measured maximum itself (MCON-07-F1, decided 2026-10-08): SELECT counts here are deterministic, so a query added to
#: a page fails this test and its author says in the plan what the page now reads. Measured after MCON-07 step 6 (the
#: access map in one statement, Flow's Rising risk and watermark, Operations' queues, governance, manual scans and
#: parser health folded): posture 17, flow 22, operations 23 in the heaviest case. Earlier ceilings were measured plus
#: two: 19, 24 and 25; before step 6 29, 37 and 39 (step 5), and before MCON-07 56, 76 and 54 (MCON-06: 53, 73, 51
#: plus three). Lower a ceiling when a page gets cheaper; never raise one without saying in the plan what the page
#: now does that it did not. Operations 24 since SCANCFG-01 phase 6 (0.8.23): one SELECT for the "Left out" chips of
#: its coverage cells (`coverage_service._latest_definition_runs`, read only by the pages that draw the chip).
#: METRICS-ALLTIME (0.8.26) added one SELECT to Posture for the "All time" card (`finding_ledger_service.alltime_counts`,
#: one aggregate whatever the number of projects; tests/test_metrics_alltime.py pins that); the ceiling held at 17.
CEILING = {'posture': 17, 'flow': 22, 'operations': 24}


def _today():
    return datetime.now(timezone.utc).date()


class MetricsSqlBudgetTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        with self.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(self.app)
            self._seed_base()
            self.first_project = db.session.query(NativeProject).order_by(NativeProject.id).first().id
            db.session.remove()
            self.engine = db.engine

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()
            db.engine.dispose()

    # -- data ---------------------------------------------------------------------------------------

    def _seed_base(self):
        for sev in ('Critical', 'High', 'Medium', 'Low'):
            if db.session.query(SLAInstanceConfig).filter_by(severity=sev).first() is None:
                db.session.add(SLAInstanceConfig(severity=sev, days=30, enabled=True))
        admin = User(id="budget-admin", name="Admin", email="admin@budget.test")
        admin.role = "admin"
        dev = User(id="budget-dev", name="Dev", email="dev@budget.test")
        dev.role = "developer"
        db.session.add_all([admin, dev])
        portfolios = [NativeProduct(name=f"Portfolio {i}") for i in range(3)]
        tools = [NativeScanTool(name=n) for n in ("Trivy Scan", "Semgrep Scan", "Gitleaks Scan")]
        manager = NativeAppUser(username="mgr", first_name="M", last_name="G", email="mgr@budget.test")
        tech = NativeAppUser(username="tech", first_name="T", last_name="C", email="tech@budget.test")
        team = NativeTeam(name="Budget Team")
        db.session.add_all(portfolios + tools + [manager, tech, team])
        db.session.flush()
        # Plain ids: the objects belong to sessions that end before the dataset is grown.
        self.portfolio_ids = [p.id for p in portfolios]
        self.tool_ids = [t.id for t in tools]
        self.manager_id, self.tech_id, self.team_id = manager.id, tech.id, team.id
        db.session.add(NativeTeamMember(team_id=self.team_id, user_id=dev.id, role='member'))
        # Threat intel, so the KEV / EPSS branches of the pages run at every size.
        db.session.add_all([NativeVulnIntel(cve="CVE-2026-1001", kev_listed=True, epss_score=0.92),
                            NativeVulnIntel(cve="CVE-2026-1002", kev_listed=False, epss_score=0.45)])
        self._n = 0
        self._add_projects(4, findings_per_test=10, scoped=3)
        self._snapshots()
        db.session.commit()

    def _add_projects(self, count, *, findings_per_test, scoped):
        """`count` more projects (2 environments x 2 tests each); the first `scoped` are the developer's."""
        today = _today()
        sevs = ('Critical', 'High', 'Medium', 'Low')
        existing = db.session.query(NativeProject).count()
        new_projects = []
        for p in range(count):
            proj = NativeProject(name=f"proj-{existing + p}", prod_type_id=self.portfolio_ids[(existing + p) % 3],
                                 product_manager_id=self.manager_id, technical_contact_id=self.tech_id)
            db.session.add(proj)
            db.session.flush()
            new_projects.append(proj)
            if p < scoped:
                db.session.add(NativeProjectMember(product_id=proj.id, user_id="budget-dev", access_level='developer'))
                db.session.add(NativeProjectTeam(product_id=proj.id, team_id=self.team_id, access_level='developer'))
            if p % 2 == 0:
                db.session.add(ProjectMapping(product_name=proj.name, gitlab_path=f"grp/{proj.name}"))
            for e in range(2):
                env = NativeEnvironment(name=f"env-{e}", product_id=proj.id)
                db.session.add(env)
                db.session.flush()
                for t in range(2):
                    test = NativeTest(environment_id=env.id, scan_tool_id=self.tool_ids[t], title=f"t{t}",
                                      scan_date=today)
                    db.session.add(test)
                    db.session.flush()
                    for d in (1, 5, 20):
                        db.session.add(NativeTestImport(
                            test_id=test.id, created=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=d),
                            findings_new=3, status='ok' if (self._n + d) % 5 else 'error'))
                    findings = []
                    for _ in range(findings_per_test):
                        self._n += 1
                        n = self._n
                        f = NativeFinding(test_id=test.id, title=f"f{n}", severity=sevs[n % 4],
                                          date=today - timedelta(days=(n * 7) % 100), active=True,
                                          false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                                          cve="CVE-2026-1001" if n % 11 == 0 else ("CVE-2026-1002" if n % 13 == 0 else None))
                        mode = n % 7
                        if mode == 0:
                            f.active = False
                            f.mitigated = datetime.combine(today - timedelta(days=(n * 3) % 25), datetime.min.time())
                        elif mode == 1:
                            f.risk_accepted = True
                        elif mode == 2:
                            f.false_p = True
                        findings.append(f)
                    db.session.add_all(findings)
                    db.session.flush()
                    for f in findings:
                        if f.mitigated:
                            db.session.add(NativeFindingLifecycleEvent(
                                finding_id=f.id, event_type='mitigated', old_state='active', new_state='mitigated',
                                created_at=f.mitigated))
                    # Open work for the Operations queues: a pending acceptance and an open review case.
                    open_f = next((f for f in findings if f.active and not f.risk_accepted and not f.false_p), None)
                    if open_f is not None and test.id % 2 == 0:
                        ra = NativeRiskAcceptance(name=f"RA {open_f.id}", status='pending')
                        db.session.add(ra)
                        db.session.flush()
                        db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=open_f.id))
                        db.session.add(NativeReviewCase(
                            finding_id=open_f.id, product_id=proj.id, case_type='ai_needs_review',
                            case_key=f"budget-{open_f.id}", reason="needs a person", due_date=today))
            db.session.add(UploadRejection(
                bucket_start=(datetime.now(timezone.utc) - timedelta(days=1)).replace(
                    tzinfo=None, minute=0, second=0, microsecond=0),
                fingerprint=f"{proj.id:064d}", first_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1),
                last_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1), occurrences=2,
                api_version='v2', endpoint='import', http_status=400, error_code='bad_request',
                project_id=proj.id, project_name=proj.name))
        db.session.flush()
        return new_projects

    def _snapshots(self):
        now = datetime.now(timezone.utc)
        projects = db.session.query(NativeProject).all()
        for w in range(14):
            snap = SyncSnapshot(timestamp=now - timedelta(days=7 * w), total_findings=10, mitigated_findings=1,
                                active_findings=9, critical_findings=1, high_findings=2, sla_breaches=0)
            db.session.add(snap)
            db.session.flush()
            for p in projects:
                db.session.add(ProductSnapshot(snapshot_id=snap.id, product_id=p.id, name=p.name, total=10, active=9,
                                               mitigated=1, critical=1, high=2, score=80.0, sla_breaches=0))

    def _grow(self):
        """Several times the data, same shape: more projects, environments, tests and findings, and more
        of them visible to the developer."""
        with self.app.app_context():
            self._n = db.session.query(NativeFinding).count()
            self._add_projects(12, findings_per_test=15, scoped=3)
            db.session.commit()
            db.session.remove()

    # -- measuring ----------------------------------------------------------------------------------

    def _selects(self, user_id, url):
        """(status, SELECT count) of one request, made without an outer app context."""
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True
        with sql_counter.statements(self.engine, kinds=('select', 'with')) as selects:
            response = client.get(url)
        return response.status_code, len(selects)

    def _measure_all(self, pages=PAGES):
        """{(role, page, scope): SELECT count} for every page the role may open."""
        out = {}
        for role, user_id in (('admin', 'budget-admin'), ('scoped', 'budget-dev')):
            for page in pages:
                for scope, qs in (('global', ''), ('project', f'?product_id={self.first_project}')):
                    status, count = self._selects(user_id, f'/metrics/{page}{qs}')
                    if role == 'scoped' and page == 'operations':
                        self.assertEqual(status, 403, 'Operations is admin and sec_admin only')
                        continue
                    self.assertEqual(status, 200, f'{role} {page} {scope}')
                    out[(role, page, scope)] = count
        return out

    # -- tests --------------------------------------------------------------------------------------

    def test_selects_stay_under_each_pages_ceiling_and_do_not_grow_with_data(self):
        small = self._measure_all()
        self._grow()
        large = self._measure_all()
        self.assertEqual(small.keys(), large.keys())

        grew = {k: (small[k], large[k]) for k in small if large[k] > small[k]}
        self.assertEqual(grew, {}, 'SELECTs per page grew with the amount of data: a per-row query (N+1)')

        for page in PAGES:
            worst = max(v for (_role, p, _scope), v in large.items() if p == page)
            self.assertLessEqual(worst, CEILING[page],
                                 f'{page} issues {worst} SELECTs in its heaviest case; its ceiling is {CEILING[page]}')

    def _assert_meets_target(self, page):
        counts = self._measure_all(pages=(page,))
        over = {k: v for k, v in counts.items() if v > TARGET}
        self.assertEqual(over, {}, f'{page}: requests over {TARGET} SELECTs')

    # The target MET-08 set, one test per page (MCON-07). Every page meets it in every role and scope since step 6;
    # internal plan MCON-07 lists what each page still reads.
    def test_posture_meets_the_25_select_target(self):
        self._assert_meets_target('posture')

    def test_flow_meets_the_25_select_target(self):
        self._assert_meets_target('flow')

    def test_operations_meets_the_25_select_target(self):
        self._assert_meets_target('operations')


class MetricsSettingsPrefetchTestCase(unittest.TestCase):
    """The prefetch is an optimisation: every setting must read as it did before it."""

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import SystemSetting
        self.env_key = 'STREAM_LATE_K'
        self._saved_env = os.environ.pop(self.env_key, None)
        db.session.query(SystemSetting).filter(SystemSetting.key.in_(
            ['STREAM_LATE_FLOOR_HOURS', 'STREAM_LATE_HISTORY_RUNS', 'PARSER_HEALTH_SNAPSHOT',
             'COVERAGE_FRESHNESS_DAYS', 'STREAM_LATE_K'])).delete(synchronize_session=False)
        db.session.add(SystemSetting(key='STREAM_LATE_FLOOR_HOURS', value='72'))   # a value
        db.session.add(SystemSetting(key='PARSER_HEALTH_SNAPSHOT', value=''))       # an empty value
        db.session.commit()
        os.environ[self.env_key] = '9'                                              # absent in the DB, set in the environment
        db.session.remove()

    def tearDown(self):
        if self._saved_env is None:
            os.environ.pop(self.env_key, None)
        else:
            os.environ[self.env_key] = self._saved_env
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    KEYS = ('STREAM_LATE_FLOOR_HOURS', 'PARSER_HEALTH_SNAPSHOT', 'STREAM_LATE_K', 'STREAM_LATE_HISTORY_RUNS',
            'EXCLUDED_TYPES', 'INCLUDED_PROJECTS', 'GRADE_CAP_CRITICAL')

    def _read(self, prefetch):
        from routes.dashboard import _prefetch_metrics_settings
        from services.settings_service import SettingsService
        db.session.remove()      # an empty identity map: a row already loaded would be answered without SQL

        with self.app.test_request_context('/metrics/flow'):
            with sql_counter.statements(db.engine, where=lambda s, p: 'system_setting' in s) as statements:
                if prefetch:
                    _prefetch_metrics_settings('STREAM_LATE_FLOOR_HOURS', 'PARSER_HEALTH_SNAPSHOT', 'STREAM_LATE_K',
                                               'STREAM_LATE_HISTORY_RUNS')
                    after_prefetch = len(statements)
                else:
                    after_prefetch = 0
                values = {k: SettingsService().get(k, 'fallback') for k in self.KEYS}
            return values, after_prefetch, len(statements)

    def test_prefetched_values_equal_individually_read_values(self):
        plain, _, plain_queries = self._read(prefetch=False)
        prefetched, prefetch_queries, prefetched_queries = self._read(prefetch=True)
        self.assertEqual(prefetched, plain)
        # The three cases the memo must keep apart: a stored value, a stored empty value,
        # a missing row answered by the environment, and one nobody set (the caller's default).
        self.assertEqual(plain['STREAM_LATE_FLOOR_HOURS'], '72')
        self.assertEqual(plain['PARSER_HEALTH_SNAPSHOT'], '')
        self.assertEqual(plain['STREAM_LATE_K'], '9')
        # Every one of those keys, read one by one, costs a SELECT; after the prefetch none does.
        self.assertEqual(prefetched_queries, prefetch_queries)
        self.assertLess(prefetched_queries, plain_queries)

    def test_feed_switch_snapshot_reads_its_three_keys_in_one_query(self):
        """The licence band's feed switch (cold cache): the same answer as key by key, one query for the keys."""
        from models import SystemSetting
        from services import intel_feed_client
        from services.settings_service import SettingsService
        keys = ['INTEL_FEED_ENABLED', 'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY']
        saved_env = {k: os.environ.pop(k, None) for k in keys}
        try:
            def snapshot():
                db.session.remove()

                with self.app.test_request_context('/'):
                    with sql_counter.statements(db.engine, where=lambda s, p: 'system_setting' in s) as statements:
                        result = intel_feed_client._read_enabled_snapshot(None)
                return result, len(statements)

            db.session.query(SystemSetting).filter(SystemSetting.key.in_(keys)).delete(synchronize_session=False)
            db.session.commit()
            off, queries = snapshot()                       # nothing stored, nothing in the environment
            self.assertFalse(off['enabled'])
            self.assertEqual(queries, 1)

            os.environ['INTEL_FEED_URL'] = 'https://feed.example.test'   # a missing row answered by the environment
            SettingsService().set('INTEL_FEED_ENABLED', 'true')
            SettingsService().set('INTEL_FEED_LICENCE_KEY', 'k' * 24)
            on, queries = snapshot()
            self.assertTrue(on['enabled'])
            self.assertIsNotNone(on['saved'])
            self.assertEqual(queries, 2)                    # the keys, and the dates they were saved

            SettingsService().set('INTEL_FEED_LICENCE_KEY', '')          # an empty value: the feed is not on
            empty, _ = snapshot()
            self.assertFalse(empty['enabled'])
        finally:
            os.environ.pop('INTEL_FEED_URL', None)
            for k, v in saved_env.items():
                if v is not None:
                    os.environ[k] = v
            db.session.rollback()
            db.session.query(SystemSetting).filter(SystemSetting.key.in_(keys)).delete(synchronize_session=False)
            db.session.commit()


if __name__ == '__main__':
    unittest.main()
