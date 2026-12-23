"""PERF (api-latency report 5.1, 5.7, 5.9): three page fixes whose numbers must not move.

* ``/metrics/posture``: ``compute_snapshot`` runs the grouped aggregate once and sums the totals in Python. Every
  one of its 24 measures is a ``count(case ...)``, so the sum equals what the second, ungrouped query returned.
  The reference here is that second query, still built from the module's own ``_base`` and ``_measures``.
* ``/project/<id>``: the import history and the stream coverage eager-load each import's test, tool and
  environment (statements independent of the number of imports), share one per-stream count, and the 12-week
  chart is cached per project.
* ``/standards``: the ten category counts are one ``count(*) FILTER`` statement, cached; they equal the former
  per-category ``count()`` for every viewer, because the page never scoped them.
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from html import unescape

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support, sql_counter
from app import create_app
from models import db
from models.native import (
    NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool, NativeTest,
    NativeTestImport, NativeVulnIntel, SLAInstanceConfig,
)

TODAY = date(2026, 9, 25)


def _portfolio(name):
    portfolio = NativeProduct(name=name)
    db.session.add(portfolio)
    db.session.flush()
    return portfolio


class PosturePassTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config['CACHE'].clear()

        portfolio = _portfolio("Perf Posture Portfolio")
        self.projects = []
        self.envs = []
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool)
        for name in ("alpha", "beta", "gamma"):
            project = NativeProject(name=name, prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            self.projects.append(project)
            for env_name in ("Development", "Tag Release"):
                env = NativeEnvironment(name=env_name, product_id=project.id)
                db.session.add(env)
                db.session.flush()
                test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="t", scan_date=TODAY)
                db.session.add(test)
                db.session.flush()
                self.envs.append((env, test))
        for sev, enabled in (('Critical', True), ('High', True), ('Medium', True), ('Low', False)):
            row = db.session.query(SLAInstanceConfig).filter_by(severity=sev).first()
            if row is None:
                row = SLAInstanceConfig(severity=sev, days=30)
                db.session.add(row)
            row.enabled = enabled
        db.session.add_all([
            NativeVulnIntel(cve="CVE-2026-0001", kev_listed=True, epss_score=0.9),
            NativeVulnIntel(cve="CVE-2026-0002", kev_listed=True, epss_score=0.001),
            NativeVulnIntel(cve="CVE-2026-0003", kev_listed=False, epss_score=0.8),
            NativeVulnIntel(cve="CVE-2026-0004", kev_listed=False, epss_score=0.001),
        ])
        # A spread over projects, environments, severities, ages, breaches, intel and closed states.
        cves = [None, "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004", "CVE-2026-9999"]
        severities = ["Critical", "High", "Medium", "Low", "Info"]
        n = 0
        for index, (env, test) in enumerate(self.envs):
            for k in range(index + 3):
                n += 1
                db.session.add(NativeFinding(
                    test_id=test.id, title=f"f{n}", severity=severities[n % 5], cve=cves[n % 6],
                    date=TODAY - timedelta(days=(n * 17) % 130), active=True, false_p=False,
                    duplicate=False, out_of_scope=False, risk_accepted=False,
                    risk_level='urgent' if n % 4 == 0 else None,
                    sla_expiration_date=TODAY - timedelta(days=1) if n % 3 == 0 else TODAY + timedelta(days=9)))
            db.session.add(NativeFinding(test_id=test.id, title=f"closed{index}", severity="High",
                                         date=TODAY, active=True, mitigated=datetime(2026, 9, 1),
                                         false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _reference_totals(self, **filters):
        """The retired second query: every measure over the whole scope, ungrouped."""
        from services.metrics_snapshot_service import _base, _measures, _shape, epss_threshold
        measures = _measures(TODAY, epss_threshold())
        row = _base(db.session, [expr.label(name) for name, expr in measures],
                    filters.get('project_ids'), filters.get('environment_id'), filters.get('severity')).one()
        return _shape(dict(zip([name for name, _ in measures], row)))

    def test_totals_equal_the_ungrouped_query_for_every_measure(self):
        from services.metrics_snapshot_service import compute_snapshot, _measures, epss_threshold
        self.assertEqual(len(_measures(TODAY, epss_threshold())), 24)   # the report says 35; the code has 24
        ids = [p.id for p in self.projects]
        cases = [
            {},
            {'severity': 'critical'},
            {'severity': 'High'},
            {'project_ids': ids[:2]},
            {'project_ids': ids[1:], 'severity': 'medium'},
            {'environment_id': self.envs[0][0].id},
            {'group_by': 'environment'},
            {'group_by': 'environment', 'project_ids': ids[:1]},
        ]
        for kwargs in cases:
            with self.subTest(**kwargs):
                got = compute_snapshot(db.session, today=TODAY, **kwargs)
                reference_kwargs = {k: v for k, v in kwargs.items() if k != 'group_by'}
                self.assertEqual(got['totals'], self._reference_totals(**reference_kwargs))
                self.assertGreater(got['totals']['active'], 0)

    def test_rows_are_unchanged_and_sum_to_the_totals(self):
        from services.metrics_snapshot_service import compute_snapshot
        got = compute_snapshot(db.session, today=TODAY)
        self.assertEqual(sorted(r['name'] for r in got['rows']), ['alpha', 'beta', 'gamma'])
        self.assertEqual(sum(r['active'] for r in got['rows']), got['totals']['active'])
        self.assertEqual(sum(r['breaches'] for r in got['rows']), got['totals']['breaches'])
        env_rows = compute_snapshot(db.session, today=TODAY, group_by='environment')['rows']
        self.assertEqual(len(env_rows), 6)
        self.assertEqual(sum(r['active'] for r in env_rows), got['totals']['active'])

    def test_empty_scope_is_all_zeros(self):
        from services.metrics_snapshot_service import compute_snapshot
        got = compute_snapshot(db.session, today=TODAY, project_ids=[])
        self.assertEqual((got['rows'], got['totals']['active']), ([], 0))
        db.session.query(NativeFinding).delete()
        db.session.commit()
        got = compute_snapshot(db.session, today=TODAY)
        self.assertEqual((got['rows'], got['totals']['active'], got['totals']['aging']['90+']), ([], 0, 0))

    def test_one_aggregate_statement_instead_of_two(self):
        from services.metrics_snapshot_service import compute_snapshot
        self.app.config['CACHE'].clear()
        with sql_counter.statements(db.engine, kinds=('select', 'with')) as seen:
            compute_snapshot(db.session, today=TODAY)
        aggregates = [s for s in seen if 'count' in s.lower() and 'n_finding' in s.lower()]
        self.assertEqual(len(aggregates), 1, seen)

    def test_intel_freshness_is_read_once_per_window_and_matches_the_table(self):
        from services.metrics_snapshot_service import compute_snapshot
        expected = db.session.query(db.func.max(NativeVulnIntel.updated_at)).scalar()
        self.assertIsNotNone(expected)
        first = compute_snapshot(db.session, today=TODAY)['intel_updated_at']
        self.assertEqual(first, expected)
        with sql_counter.statements(db.engine, kinds=('select',),
                                    where=lambda s, p: 'max(n_vuln_intel.updated_at)' in s.lower()) as seen:
            second = compute_snapshot(db.session, today=TODAY)['intel_updated_at']
        self.assertEqual(second, expected)
        self.assertEqual(len(seen), 0, 'a second call inside the window still scanned n_vuln_intel')


class ProjectPageQueriesTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config['CACHE'].clear()
        portfolio = _portfolio("Perf Project Portfolio")
        self.project = NativeProject(name="perf-project", prod_type_id=portfolio.id)
        self.other = NativeProject(name="perf-other", prod_type_id=portfolio.id)
        db.session.add_all([self.project, self.other])
        db.session.flush()
        self.env = NativeEnvironment(name="Development", product_id=self.project.id)
        db.session.add(self.env)
        db.session.flush()
        self.tools = [NativeScanTool(name=f"Tool {i}") for i in range(6)]
        db.session.add_all(self.tools)
        db.session.commit()
        # Plain ids: the tests expunge the session between measurements.
        self.project_name = 'perf-project'
        self.project_id, self.other_id, self.env_id = self.project.id, self.other.id, self.env.id
        self.tool_ids = [t.id for t in self.tools]

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _imports(self, count, start=0):
        for i in range(start, start + count):
            test = NativeTest(environment_id=self.env_id, scan_tool_id=self.tool_ids[i % 6],
                              title=f"stream {i}", service='app', branch_tag='dev', tags=[])
            db.session.add(test)
            db.session.flush()
            db.session.add(NativeFinding(test_id=test.id, title=f"finding {i}", severity="High", date=TODAY,
                                         active=True, false_p=False, duplicate=False, out_of_scope=False,
                                         risk_accepted=False))
            db.session.add(NativeTestImport(test_id=test.id, created=datetime(2026, 9, 24, 12, 0) - timedelta(minutes=i)))
        db.session.commit()
        db.session.expunge_all()

    def _page_panels(self):
        from services.findings_service import FindingsService
        service = FindingsService(db.session)
        with sql_counter.statements(db.engine, kinds=('select', 'with')) as seen:
            active = service.get_active_by_stream(self.project_id)
            history = service.get_test_imports(self.project_id, active_by_stream=active)
            coverage = service.get_stream_coverage(self.project_id, active_by_stream=active)
        return history, coverage, len(seen)

    def test_statement_count_does_not_grow_with_the_number_of_imports(self):
        self._imports(3)
        history3, coverage3, statements3 = self._page_panels()
        db.session.expunge_all()
        self._imports(15, start=3)
        history18, coverage18, statements18 = self._page_panels()
        self.assertEqual(len(history3), 3)
        self.assertEqual((len(history18), len(coverage18)), (18, 18))
        self.assertEqual(statements3, statements18)
        self.assertLessEqual(statements18, 4)
        self.assertTrue(all(row['scan_type'].startswith('Tool ') and row['engagement_name'] == 'Development'
                            for row in history18))

    def test_a_shared_active_count_gives_the_same_rows_as_each_computing_its_own(self):
        from services.findings_service import FindingsService
        self._imports(8)
        service = FindingsService(db.session)
        shared = service.get_active_by_stream(self.project_id)
        self.assertEqual(service.get_test_imports(self.project_id, active_by_stream=shared),
                         service.get_test_imports(self.project_id))
        self.assertEqual(service.get_stream_coverage(self.project_id, active_by_stream=shared),
                         service.get_stream_coverage(self.project_id))
        self.assertEqual(sum(r['active_count'] for r in service.get_stream_coverage(self.project_id)), 8)

    def _snapshot(self, project_id, project_name, *, active, breaches=0, days_ago=2):
        from models.dashboard import ProductSnapshot, SyncSnapshot
        snap = SyncSnapshot(timestamp=datetime.now(timezone.utc) - timedelta(days=days_ago), active_findings=active,
                            sla_breaches=breaches, total_findings=active, mitigated_findings=0,
                            critical_findings=0, high_findings=0)
        db.session.add(snap)
        db.session.flush()
        db.session.add(ProductSnapshot(snapshot_id=snap.id, product_id=project_id, name=project_name, total=active,
                                       active=active, mitigated=0, critical=1, high=2, sla_breaches=breaches))
        db.session.commit()

    def test_historical_metrics_are_cached_per_project_with_the_same_data(self):
        from services.findings_service import FindingsService
        service = FindingsService(db.session)
        self._snapshot(self.project_id, self.project_name, active=10, breaches=2)
        self._snapshot(self.other_id, 'perf-other', active=40, breaches=0)
        direct = service._compute_product_historical_metrics(self.project_id)
        first = service.get_product_historical_metrics(self.project_id)
        self.assertEqual(first, direct)
        self.assertIn(80, first['sla_compliance'])
        # A new snapshot inside the window is not visible; the other project has its own entry.
        self._snapshot(self.project_id, self.project_name, active=50, breaches=0, days_ago=1)
        with sql_counter.statements(db.engine, kinds=('select',),
                                    where=lambda s, p: 'product_snapshot' in s.lower()) as seen:
            again = service.get_product_historical_metrics(self.project_id)
        self.assertEqual((again, len(seen)), (first, 0))
        other = service.get_product_historical_metrics(self.other_id)
        self.assertEqual(other['active'], [40])
        self.assertNotEqual(other, first)
        # The window is a parameter of the key too.
        self.assertEqual(service.get_product_historical_metrics(self.project_id, weeks=1),
                         service._compute_product_historical_metrics(self.project_id, weeks=1))


class StandardsCountsTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        with cls.app.app_context():
            from models import User
            from services.migration_service import run_migrations
            from services.taxonomy_service import TaxonomyService
            run_migrations(cls.app)
            TaxonomyService.invalidate_cache()
            for uid, role in (("perf_admin", "admin"), ("perf_viewer", "viewer")):
                user = User(id=uid, name=uid, email=f"{uid}@test.com")
                user.role = role
                db.session.add(user)
            portfolio = _portfolio("Perf Standards Portfolio")
            project = NativeProject(name="perf-standards", prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name="prod", product_id=project.id)
            db.session.add(env)
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_date=TODAY)
            db.session.add(test)
            db.session.flush()

            def finding(title, **kw):
                fields = dict(test_id=test.id, title=title, severity="High", date=TODAY, active=True, false_p=False,
                              duplicate=False, out_of_scope=False, risk_accepted=False, tags=[])
                fields.update(kw)
                db.session.add(NativeFinding(**fields))

            finding("a01 tag", tags=["OWASP-A01:2025"])
            finding("a01 tag again", tags=["OWASP-A01:2025", "x"])
            finding("a01 in description only", description="see OWASP-A01:2025 for details")
            finding("a05 tag", tags=["OWASP-A05:2025"])
            finding("a05 closed", tags=["OWASP-A05:2025"], active=False, mitigated=datetime(2026, 9, 1))
            finding("injection by cwe", cwe="CWE-89")
            finding("injection by bare cwe", cwe="79")
            finding("dependency with tag", tags=["sca", "OWASP-A01:2025"])
            finding("untagged")
            db.session.commit()
            db.session.remove()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            db.session.remove()

    def setUp(self):
        self.app.config['CACHE'].clear()

    def _login(self, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess["_user_id"] = uid
            sess["_fresh"] = True
        return client

    def _catalog(self):
        from services.standards_data import localized_guide
        from services.taxonomy_service import TaxonomyService
        return [localized_guide(item) for item in TaxonomyService.get_owasp_catalog('2025').values()]

    def test_one_statement_gives_the_former_per_category_counts(self):
        from routes.standards import _active_counts_for_categories, _get_active_finding_count_for_category
        with self.app.test_request_context('/standards'):
            items = self._catalog()
            self.assertEqual(len(items), 10)
            former = {i['code']: _get_active_finding_count_for_category(i) for i in items}
            with sql_counter.statements(db.engine, kinds=('select', 'with')) as seen:
                got = _active_counts_for_categories(items)
            self.assertEqual(got, former)
            self.assertEqual(len(seen), 1, seen)
            # Two tagged and one by description; the dependency finding is excluded. (A CWE mapping may add more.)
            self.assertGreaterEqual(got['A01'], 3)
            self.assertGreaterEqual(got['A05'], 1)
            db.session.remove()

    def test_second_call_is_served_from_the_cache(self):
        from routes.standards import _active_counts_for_categories
        with self.app.test_request_context('/standards'):
            items = self._catalog()
            first = _active_counts_for_categories(items)
            with sql_counter.statements(db.engine, kinds=('select', 'with')) as seen:
                second = _active_counts_for_categories(items)
            self.assertEqual((second, len(seen)), (first, 0))
            db.session.remove()

    def test_the_page_shows_the_same_counts_to_two_different_viewers(self):
        from routes.standards import _get_active_finding_count_for_category
        pattern = re.compile(r'owasp=(A\d\d)"[^>]*title="View (\d+) active findings')
        with self.app.test_request_context('/standards'):
            former = {i['code']: _get_active_finding_count_for_category(i) for i in self._catalog()}
            db.session.remove()
        expected = {code: n for code, n in former.items() if n}
        self.assertTrue(expected)
        for uid in ("perf_admin", "perf_viewer", "perf_admin"):   # the last call is a cache hit
            res = self._login(uid).get('/standards')
            self.assertEqual(res.status_code, 200, uid)
            shown = {code: int(n) for code, n in pattern.findall(unescape(res.data.decode()))}
            self.assertEqual(shown, expected, uid)


if __name__ == '__main__':
    unittest.main()
