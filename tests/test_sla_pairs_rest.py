"""PERF (api-latency report 5.1, third pass): every other caller of the SLA breach test joins the enabled pairs.

`tests/test_perf_posture_2.py` moved the posture page from ``(project_id, severity) IN (<pairs subquery>)`` to a LEFT JOIN
of ``SLAService.enabled_pairs_table()``, because PostgreSQL re-read the subquery for every finding when it did not hash
it. The same join now serves the findings list with ``breached=true`` and its counts block, the project grade counts
(``get_project_stats``, ``get_developer_products``), the Activity Center breach list, the SLA due rows behind the SLA
outcome rates and the daily freeze, and the CI gate's breach count.

The oracle is the retired form: ``SLAService.enabled_filter`` patched so that it ignores ``pairs`` and tests the policy
with ``IN (subquery)`` again (``breach_filter`` calls it). Each caller's result with the join must equal the result
with the patch, on seeded data with instance on / off / absent policies, portfolio and project overrides, an
environment without a project, mixed-case severities, past / future / NULL deadlines, open / closed / false-positive /
risk-accepted / duplicate rows, and viewers scoped to part of the projects. A structure check pins that each changed
statement joins the pairs table and no longer carries the tuple IN.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support, sql_counter
from app import create_app
from models import db, User
from models.native import (
    NativeEnvironment, NativeFinding, NativeFindingObservation, NativeProduct, NativeProject, NativeProjectMember,
    NativeScanTool, NativeTest, NativeTestImport, NativeVulnIntel, SLAInstanceConfig, SLAProductConfig,
    SLAProjectConfig,
)
from services.sla_service import SLAService

TODAY = datetime.now(timezone.utc).date()
OLD_IN = re.compile(r', n_finding\.severity\) IN \(')       # the tuple IN, whatever the first element is


class SlaPairsRestTest(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config['CACHE'].clear()

        self.admin = User(id="pr-admin", name="PR Admin", email="admin@pr.test")
        self.admin.role = "admin"
        self.viewer = User(id="pr-viewer", name="PR Viewer", email="viewer@pr.test")
        self.viewer.role = "user"
        self.alpha_viewer = User(id="pr-alpha", name="PR Alpha", email="alpha@pr.test")
        self.alpha_viewer.role = "user"
        db.session.add_all([self.admin, self.viewer, self.alpha_viewer])
        portfolios = [NativeProduct(name="pr-portfolio-1"), NativeProduct(name="pr-portfolio-2")]
        db.session.add_all(portfolios)
        db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool)
        self.projects, self.envs = [], []
        for index, name in enumerate(("alpha", "beta", "gamma", "delta")):
            project = NativeProject(name=name, prod_type_id=portfolios[index % 2].id)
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
        # An environment whose project is NULL: the instance policy applies.
        orphan = NativeEnvironment(name="Orphan", product_id=None)
        db.session.add(orphan)
        db.session.flush()
        orphan_test = NativeTest(environment_id=orphan.id, scan_tool_id=tool.id, title="t", scan_date=TODAY)
        db.session.add(orphan_test)
        db.session.flush()
        self.orphan_env = orphan
        self.envs.append((orphan, orphan_test))

        # Instance: Critical, High, Low on; Medium off; Info has no row at all.
        for severity, days, enabled in (('Critical', 7, True), ('High', 14, True), ('Medium', 30, False),
                                        ('Low', 60, True)):
            row = db.session.query(SLAInstanceConfig).filter_by(severity=severity).first()
            if row is None:
                row = SLAInstanceConfig(severity=severity, days=days)
                db.session.add(row)
            row.enabled = enabled
        info = db.session.query(SLAInstanceConfig).filter_by(severity='Info').first()
        if info is not None:
            db.session.delete(info)
        # Portfolio 2 turns Low off and keeps Critical on; project beta (portfolio 2) turns High off and Medium
        # on; project alpha turns Medium on.
        db.session.add_all([
            SLAProductConfig(product_type_id=portfolios[1].id, severity='Low', days=10, enabled=False),
            SLAProductConfig(product_type_id=portfolios[1].id, severity='Critical', days=3, enabled=True),
            SLAProjectConfig(product_id=self.projects[1].id, severity='High', days=5, enabled=False),
            SLAProjectConfig(product_id=self.projects[1].id, severity='Medium', days=5, enabled=True),
            SLAProjectConfig(product_id=self.projects[0].id, severity='Medium', days=5, enabled=True),
        ])
        db.session.add_all([
            NativeVulnIntel(cve="CVE-2026-0001", kev_listed=True, epss_score=0.9),
            NativeVulnIntel(cve="CVE-2026-0003", kev_listed=False, epss_score=0.8),
            NativeVulnIntel(cve="CVE-2026-0004", kev_listed=False, epss_score=0.001),
        ])
        cves = [None, "CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0004", "CVE-2026-9999", None]
        severities = ["Critical", "High", "Medium", "Low", "Info", "high"]    # the last one: mixed case
        n = 0
        for index, (env, test) in enumerate(self.envs):
            for k in range(index + 4):
                n += 1
                if n % 7 == 0:
                    deadline = None
                elif n % 3 == 1:
                    deadline = TODAY + timedelta(days=9)
                else:
                    deadline = TODAY - timedelta(days=1 + n % 5)
                db.session.add(NativeFinding(
                    test_id=test.id, title=f"f{n}", severity=severities[n % 6], cve=cves[n % 6],
                    date=TODAY - timedelta(days=(n * 17) % 130), active=True, false_p=False,
                    duplicate=False, out_of_scope=False, risk_accepted=False,
                    risk_level='urgent' if n % 4 == 0 else None, sla_expiration_date=deadline))
            # closed, false positive, risk accepted, duplicate: none of these is open
            for flag in ('closed', 'fp', 'ra', 'dup'):
                db.session.add(NativeFinding(
                    test_id=test.id, title=f"{flag}{index}", severity="High", date=TODAY,
                    active=flag == 'dup', mitigated=datetime(2026, 9, 1) if flag == 'closed' else None,
                    false_p=flag == 'fp', duplicate=flag == 'dup', out_of_scope=False, risk_accepted=flag == 'ra',
                    sla_expiration_date=TODAY - timedelta(days=3)))
        # Viewers: two of the four projects, and alpha alone (small enough that the Activity Center's limit of 8 is
        # not reached, so its order of ties cannot differ between the two forms).
        for project in self.projects[:2]:
            db.session.add(NativeProjectMember(product_id=project.id, user_id=self.viewer.id, access_level="viewer"))
        db.session.add(NativeProjectMember(product_id=self.projects[0].id, user_id=self.alpha_viewer.id,
                                           access_level="viewer"))
        db.session.commit()

        # A scan of beta's first environment that observed some of its findings (the gate's scan scope).
        beta_env, beta_test = self.envs[2]
        self.scan_import = NativeTestImport(test_id=beta_test.id, status='ok')
        db.session.add(self.scan_import)
        db.session.flush()
        beta_findings = db.session.query(NativeFinding).filter(NativeFinding.test_id == beta_test.id).all()
        for position, finding in enumerate(beta_findings):
            db.session.add(NativeFindingObservation(
                test_import_id=self.scan_import.id, finding_id=finding.id, test_id=beta_test.id,
                environment_id=beta_env.id, outcome='closed' if position % 4 == 3 else 'seen_unchanged'))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    # -- the oracle: the retired IN (subquery) form --------------------------------------------------------------

    @staticmethod
    def retired_form():
        """`enabled_filter` without the joined pairs: the tuple IN (subquery) test, as before the join."""
        original = SLAService.enabled_filter

        def retired(project_id_expr, severity_expr, pairs=None):
            return original(project_id_expr, severity_expr)

        return mock.patch.object(SLAService, 'enabled_filter', staticmethod(retired))

    def both(self, produce):
        """(new, old): what `produce()` returns with the join and with the retired form."""
        self.app.config['CACHE'].clear()
        new = produce()
        db.session.expire_all()
        self.app.config['CACHE'].clear()
        with self.retired_form():
            old = produce()
        db.session.expire_all()
        return new, old

    @staticmethod
    def _by_id(rows):
        return sorted(rows, key=lambda row: row['id'])

    # -- findings list and its counts ------------------------------------------------------------------------------

    def test_findings_list_with_breached_equals_the_in_subquery_form(self):
        from services.findings_service import FindingsService
        ids = [p.id for p in self.projects]
        cases = [
            {},
            {'active_only': True},
            {'product_ids': ids[:2]},                       # the viewer's scope
            {'product_ids': ids[1:], 'severity': 'High'},
            {'product_id': ids[0]},
            {'product_type_id': self.projects[1].prod_type_id},
            {'preset': 'sla_breached'},
            {'exploitable_only': True},
            {'page': 1, 'per_page': 5, 'return_total': True},
            {'product_ids': []},
        ]
        service = FindingsService(db.session)
        any_rows = False
        for kwargs in cases:
            def produce(kwargs=kwargs):
                return service.get_all_findings(breached_only=True, **kwargs)
            new, old = self.both(produce)
            if isinstance(new, tuple):
                (new_rows, new_total), (old_rows, old_total) = new, old
                self.assertEqual(new_total, old_total, kwargs)
            else:
                new_rows, old_rows = new, old
            self.assertEqual(self._by_id(new_rows), self._by_id(old_rows), kwargs)
            self.assertEqual(len({row['id'] for row in new_rows}), len(new_rows), f'a finding repeated: {kwargs}')
            any_rows = any_rows or bool(new_rows)
        self.assertTrue(any_rows)
        # The data exercises the policy: not every finding with a past deadline is a breach.
        everything = service.get_all_findings()
        breached = service.get_all_findings(breached_only=True)
        self.assertGreater(len(breached), 0)
        self.assertLess(len(breached), len(everything))

    def test_finding_counts_equal_the_in_subquery_form(self):
        from services.findings_service import FindingsService
        ids = [p.id for p in self.projects]
        cases = [
            {},
            {'breached_only': True},
            {'product_ids': ids[:2]},
            {'product_ids': ids[:2], 'breached_only': True},
            {'severity': 'High'},
            {'preset': 'sla_breached'},
            {'exploitable_only': True},
            {'product_id': ids[1], 'breached_only': True},
            {'product_ids': []},
        ]
        service = FindingsService(db.session)
        for kwargs in cases:
            new, old = self.both(lambda kwargs=kwargs: service.get_finding_counts(**kwargs))
            self.assertEqual(new, old, kwargs)
        full = service.get_finding_counts()
        self.assertGreater(full['sla_breached'], 0)
        self.assertLess(full['sla_breached'], full['total'])
        # `total` is a count over the same rows: the join repeated none.
        self.assertEqual(full['total'], db.session.query(NativeFinding).count())

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True

    @staticmethod
    def _normal(html):
        text = html.decode('utf-8', 'replace')
        text = re.sub(r'nonce="[^"]*"', 'nonce=""', text)
        text = re.sub(r'<div hidden data-whats-new-src="[^"]*"[^>]*></div>', '', text)   # shown once per session
        text = re.sub(r'<div hidden data-locale-prompt-src="[^"]*"[^>]*></div>', '', text)   # I18N-11: first page of a session
        text = re.sub(r'<div hidden data-hint-src="[^"]*"[^>]*></div>', '', text)        # so is the hint loader
        return re.sub(r'(name="csrf_token"[^>]*value=")[^"]*', r'\1', text)

    def _render(self, path, user, expect=200):
        self._login(user)
        self.app.config['CACHE'].clear()
        response = self.client.get(path)
        self.assertEqual(response.status_code, expect, path)
        return response

    def test_findings_page_equals_the_in_subquery_form_for_admin_and_scoped_viewer(self):
        paths = ['/findings?breached=true', '/findings?preset=sla_breached', '/findings?breached=true&severity=High']
        for user in (self.admin, self.viewer):
            for path in paths:
                with self.retired_form():
                    old_html = self._normal(self._render(path, user).data)
                new_html = self._normal(self._render(path, user).data)
                self.assertEqual(new_html, old_html, f'{user.id} {path}')

    # -- project grade counts ------------------------------------------------------------------------------------

    def test_project_stats_equal_the_in_subquery_form(self):
        from services.findings_service import FindingsService
        service = FindingsService(db.session)
        any_breach = False
        calls = [(p.id, None) for p in self.projects]
        calls += [(self.projects[1].id, self.envs[2][0].id), (None, self.orphan_env.id)]
        for project_id, environment_id in calls:
            new, old = self.both(lambda p=project_id, e=environment_id: service.get_project_stats(p, e))
            self.assertEqual(new, old, (project_id, environment_id))
            any_breach = any_breach or bool(new['breaches'])
        self.assertTrue(any_breach)

    def test_developer_products_equal_the_in_subquery_form(self):
        from services.findings_service import FindingsService
        service = FindingsService(db.session)
        ids = [p.id for p in self.projects]

        def shape(rows):
            return [(r['info']['id'], r['stats']) for r in rows]

        for scope in (ids, ids[:2], ids[2:3]):
            new, old = self.both(lambda scope=scope: shape(service.get_developer_products(scope)))
            self.assertEqual(new, old, scope)
        full, _ = self.both(lambda: shape(service.get_developer_products(ids)))
        breaches = {pid: stats['breaches'] for pid, stats in full}
        self.assertTrue(any(breaches.values()))
        self.assertGreater(len(set(breaches.values())), 1)         # the policy, not one count for everyone

    # -- Activity Center -------------------------------------------------------------------------------------------

    def test_activity_center_breaches_equal_the_in_subquery_form(self):
        def produce(user):
            def run():
                response = self._render('/api/activity-center', user)
                return [(row['id'], row['expiration']) for row in response.get_json()['sla_breaches']]
            return run

        for user in (self.alpha_viewer, self.viewer):
            new, old = self.both(produce(user))
            # Ties of the deadline may order differently, and the limit of 8 may pick other tied rows; the viewer
            # `alpha` is small enough for neither to matter, the other is compared by deadlines.
            if user is self.alpha_viewer:
                self.assertLess(len(new), 8)
                self.assertEqual(sorted(new), sorted(old))
            else:
                self.assertEqual([e for _i, e in new], [e for _i, e in old])
        alpha, _ = self.both(produce(self.alpha_viewer))
        self.assertGreater(len(alpha), 0)

    # -- SLA outcomes ----------------------------------------------------------------------------------------------

    def test_sla_due_rows_and_outcomes_equal_the_in_subquery_form(self):
        from services.metrics_flow_service import _sla_due_rows, compute_sla_outcomes
        lo, hi = TODAY - timedelta(days=40), TODAY + timedelta(days=20)
        new, old = self.both(lambda: sorted(tuple(r) for r in _sla_due_rows(db.session, lo, hi).all()))
        self.assertEqual(new, old)
        self.assertGreater(len(new), 0)
        self.assertEqual(len({r[0] for r in new}), len(new), 'a finding repeated')
        # The policy filters: fewer rows than findings with a deadline in the window that are not dismissed.
        candidates = (db.session.query(NativeFinding).filter(
            NativeFinding.sla_expiration_date >= lo, NativeFinding.sla_expiration_date <= hi,
            NativeFinding.false_p.is_(False), NativeFinding.duplicate.is_(False),
            NativeFinding.out_of_scope.is_(False)).count())
        self.assertLess(len(new), candidates)

        ids = [p.id for p in self.projects]
        for scope in (None, ids[:2], ids[3:]):
            def produce(scope=scope):
                return compute_sla_outcomes(db.session, TODAY - timedelta(days=40), TODAY, project_ids=scope,
                                            today=TODAY)
            new_outcomes, old_outcomes = self.both(produce)
            self.assertEqual(new_outcomes, old_outcomes, scope)

    # -- the CI gate -----------------------------------------------------------------------------------------------

    def _gate_headers(self):
        from services.api_token_service import generate_api_token
        token_obj, raw = generate_api_token("pairs-rest-token", scopes="gate", all_projects=True)
        db.session.add(token_obj)
        db.session.commit()
        return {"Authorization": f"Token {raw}"}

    def test_gate_breach_count_equals_the_in_subquery_form(self):
        headers = self._gate_headers()
        beta_test = self.envs[2][1]

        def produce(query):
            def run():
                response = self.client.get(f"/api/v2/gate/?{query}", headers=headers)
                return response.status_code, response.get_json()
            return run

        queries = [f"product_id={p.id}&fail_on_sla_breach=true" for p in self.projects]
        queries.append(f"product_id={self.projects[1].id}&test_id={beta_test.id}&fail_on_sla_breach=true")
        queries.append(f"product_id={self.projects[0].id}&fail_on_sla_breach=true&max_critical=3&max_risk_level=low")
        queries.append(f"product_id={self.projects[0].id}")                      # the breach count is not asked for
        seen_breach = set()
        for query in queries:
            new, old = self.both(produce(query))
            self.assertEqual(new, old, query)
            for violation in new[1]['violations']:
                if violation['rule'] == 'fail_on_sla_breach':
                    seen_breach.add(violation['actual'])
        self.assertTrue(seen_breach)
        self.assertGreater(len(seen_breach), 1)     # different projects have different counts: the policy decides

    # -- structure -------------------------------------------------------------------------------------------------

    def _breach_statements(self, produce):
        with sql_counter.statements(db.engine) as seen:
            produce()
        return [s for s in seen if 'sla_expiration_date <' in s]

    def _assert_joined(self, statements, name='sla_enabled_pairs'):
        self.assertGreaterEqual(len(statements), 1)
        for statement in statements:
            flat = ' '.join(statement.split())
            self.assertIn(name, flat)
            self.assertIn('LEFT OUTER JOIN', flat)
            self.assertNotRegex(flat, OLD_IN)

    def test_every_changed_statement_joins_the_pairs_table(self):
        from services.findings_service import FindingsService
        from services.metrics_flow_service import _sla_due_rows
        service = FindingsService(db.session)
        ids = [p.id for p in self.projects]
        headers = self._gate_headers()

        self._assert_joined(self._breach_statements(lambda: service.get_all_findings(breached_only=True)))
        self._assert_joined(self._breach_statements(lambda: service.get_finding_counts(breached_only=False)),
                            'sla_enabled_pairs_counts')
        self._assert_joined(self._breach_statements(lambda: service.get_project_stats(ids[0])))
        self._assert_joined(self._breach_statements(lambda: service.get_developer_products(ids)))
        self._login(self.alpha_viewer)
        self._assert_joined(self._breach_statements(lambda: self.client.get('/api/activity-center')))
        window = (TODAY - timedelta(days=40), TODAY + timedelta(days=20))
        self._assert_joined(self._breach_statements(lambda: _sla_due_rows(db.session, *window).all()))
        self._assert_joined(self._breach_statements(lambda: self.client.get(
            f'/api/v2/gate/?product_id={ids[0]}&fail_on_sla_breach=true', headers=headers)))

        # The oracle really is the other form (so the checks above could fail).
        with self.retired_form():
            old = self._breach_statements(lambda: service.get_project_stats(ids[0]))
        self.assertTrue(any(OLD_IN.search(' '.join(s.split())) for s in old))


if __name__ == '__main__':
    unittest.main()
