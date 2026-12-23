"""PERF (api-latency report 5.1, second pass): `/metrics/posture` must not change a number while it gets faster.

The remaining 2.9 s on the VM was one cause. The SLA breach test read the policy as
``(project_id, severity) IN (<project x severity subquery>)``. The config tables are tiny and rarely analysed, so
PostgreSQL estimated that subquery at ~135,000 rows, did not hash it, and re-read it for every active finding
(``SubPlan`` with ``loops=17525`` in EXPLAIN ANALYZE: 1.8 s for the snapshot, 0.4 s for the grades, 0.34 s for the
earliest SLA dates). The three statements now LEFT JOIN the same pairs as a derived table
(``SLAService.enabled_pairs_table()``); a join does not depend on the estimate.

The oracle is the retired form, still reachable without ``pairs=``. It is compared here on seeded data with
several projects, portfolios, policy overrides (project, portfolio, instance, disabled, absent), an environment
without a project, closed / false-positive / risk-accepted findings, and a viewer whose scope is two of the
four projects: the numbers and the rendered page must be identical.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from sqlalchemy import case, func

from tests import pg_support, sql_counter
from app import create_app
from models import db, User
from models.native import (
    NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeProjectMember, NativeScanTool,
    NativeTest, NativeVulnIntel, SLAInstanceConfig, SLAProductConfig, SLAProjectConfig,
)

TODAY = datetime.now(timezone.utc).date()


class PosturePerfTwoTest(unittest.TestCase):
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

        self.admin = User(id="p2-admin", name="P2 Admin", email="admin@p2.test")
        self.admin.role = "admin"
        self.viewer = User(id="p2-viewer", name="P2 Viewer", email="viewer@p2.test")
        self.viewer.role = "user"
        db.session.add_all([self.admin, self.viewer])
        portfolios = [NativeProduct(name="p2-portfolio-1"), NativeProduct(name="p2-portfolio-2")]
        db.session.add_all(portfolios)
        db.session.flush()
        self.portfolio_ids = [portfolio.id for portfolio in portfolios]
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
        # An environment whose project is NULL: the instance policy applies, and it is only in the totals.
        orphan = NativeEnvironment(name="Orphan", product_id=None)
        db.session.add(orphan)
        db.session.flush()
        orphan_test = NativeTest(environment_id=orphan.id, scan_tool_id=tool.id, title="t", scan_date=TODAY)
        db.session.add(orphan_test)
        db.session.flush()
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
        severities = ["Critical", "High", "Medium", "Low", "Info", "high"]
        n = 0
        for index, (env, test) in enumerate(self.envs):
            for k in range(index + 4):
                n += 1
                db.session.add(NativeFinding(
                    test_id=test.id, title=f"f{n}", severity=severities[n % 6], cve=cves[n % 6],
                    date=TODAY - timedelta(days=(n * 17) % 130), active=True, false_p=False,
                    duplicate=False, out_of_scope=False, risk_accepted=False,
                    risk_level='urgent' if n % 4 == 0 else None,
                    sla_expiration_date=(TODAY - timedelta(days=1 + n % 5)) if n % 3 != 1
                    else (TODAY + timedelta(days=9))))
            # closed, false positive, risk accepted, duplicate: none of these is open
            for flag in ('closed', 'fp', 'ra', 'dup'):
                db.session.add(NativeFinding(
                    test_id=test.id, title=f"{flag}{index}", severity="High", date=TODAY,
                    active=flag == 'dup', mitigated=datetime(2026, 9, 1) if flag == 'closed' else None,
                    false_p=flag == 'fp', duplicate=flag == 'dup', out_of_scope=False, risk_accepted=flag == 'ra',
                    sla_expiration_date=TODAY - timedelta(days=3)))
        db.session.add(NativeProjectMember(product_id=self.projects[0].id, user_id=self.viewer.id,
                                           access_level="viewer"))
        db.session.add(NativeProjectMember(product_id=self.projects[1].id, user_id=self.viewer.id,
                                           access_level="viewer"))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    # -- the oracle: the retired IN (subquery) form, reachable by not passing ``pairs`` -------------------------------

    def _old_snapshot(self, project_ids=None, environment_id=None, severity=None, group_by='project'):
        from services.metrics_snapshot_service import _base, _measures, _shape, epss_threshold
        measures = _measures(TODAY, epss_threshold())
        labels = [name for name, _ in measures]
        if group_by == 'project':
            keys = [NativeProject.id.label('id'), NativeProject.name.label('name')]
        else:
            keys = [NativeEnvironment.id.label('id'), NativeEnvironment.name.label('name')]
        q = _base(db.session, keys + [expr.label(n) for n, expr in measures], project_ids, environment_id, severity)
        if group_by == 'project':
            q = q.outerjoin(NativeProject, NativeProject.id == NativeEnvironment.product_id) \
                 .group_by(NativeProject.id, NativeProject.name)
        else:
            q = q.group_by(NativeEnvironment.id, NativeEnvironment.name)
        rows, summed = {}, {name: 0 for name in labels}
        for record in q.all():
            values = dict(zip(['id', 'name'] + labels, record))
            for name in labels:
                summed[name] += values[name] or 0
            if values['id'] is not None:
                rows[values['id']] = _shape(values)
        return _shape(summed), rows

    def _assert_snapshot_equal(self, **kwargs):
        from services.metrics_snapshot_service import compute_snapshot
        new = compute_snapshot(db.session, today=TODAY, **kwargs)
        old_totals, old_rows = self._old_snapshot(**kwargs)
        self.assertEqual(new['totals'], old_totals, kwargs)
        new_rows = {}
        for row in new['rows']:
            new_rows[row['id']] = {k: v for k, v in row.items() if k not in ('id', 'name')}
        self.assertEqual(new_rows, old_rows, kwargs)
        return new

    def test_snapshot_equals_the_in_subquery_form(self):
        ids = [p.id for p in self.projects]
        env_of_beta = self.envs[2][0].id
        cases = [
            {'project_ids': None},
            {'project_ids': ids},
            {'project_ids': ids[:2]},                          # the viewer's scope
            {'project_ids': ids[1:], 'severity': 'high'},
            {'project_ids': ids, 'severity': 'Medium'},
            {'project_ids': ids[:2], 'environment_id': env_of_beta},
            {'project_ids': ids[:2], 'group_by': 'environment'},
            {'project_ids': ids, 'group_by': 'environment', 'severity': 'low'},
        ]
        for kwargs in cases:
            self._assert_snapshot_equal(**kwargs)
        # The data really does exercise the policy: some breaches, and not every finding is a breach.
        full = self._assert_snapshot_equal(project_ids=None)
        self.assertGreater(full['totals']['breaches'], 0)
        self.assertLess(full['totals']['breaches'], full['totals']['active'])
        self.assertGreater(len({r['breaches'] for r in full['rows']}), 1)

    def test_project_grade_counts_equal_the_in_subquery_form(self):
        from services.findings_service import FindingsService
        from services.sla_service import SLAService
        service = FindingsService(db.session)
        sub = service._project_counts_subquery()
        new = {row[0]: tuple(row[1:]) for row in db.session.query(
            sub.c.product_id, sub.c.active_count, sub.c.crit_count, sub.c.high_count, sub.c.med_count,
            sub.c.low_count, sub.c.breach_count).all()}
        robust = FindingsService._robust_active_filter()
        old = {row[0]: tuple(row[1:]) for row in db.session.query(
            NativeEnvironment.product_id,
            func.count(case((robust, NativeFinding.id), else_=None)),
            func.count(case(((NativeFinding.severity == 'Critical') & robust, NativeFinding.id), else_=None)),
            func.count(case(((NativeFinding.severity == 'High') & robust, NativeFinding.id), else_=None)),
            func.count(case(((NativeFinding.severity == 'Medium') & robust, NativeFinding.id), else_=None)),
            func.count(case(((NativeFinding.severity == 'Low') & robust, NativeFinding.id), else_=None)),
            func.count(case((SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity),
                             NativeFinding.id), else_=None)),
        ).select_from(NativeFinding)
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .group_by(NativeEnvironment.product_id).all()}
        self.assertEqual(new, old)
        self.assertTrue(any(v[5] for v in new.values()))

    # -- the page -----------------------------------------------------------------------------------------------------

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
        return re.sub(r'(name="csrf_token"[^>]*value=")[^"]*', r'\1', text)

    def _render(self, path, user):
        self._login(user)
        self.app.config['CACHE'].clear()
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return self._normal(response.data)

    def test_page_equals_the_in_subquery_form_for_admin_and_scoped_viewer(self):
        from services.sla_service import SLAService
        original = SLAService.breach_filter

        def retired_form(project_id_expr, severity_expr, today=None, pairs=None):
            return original(project_id_expr, severity_expr, today)      # ignores ``pairs``: IN (subquery)

        paths = ['/metrics/posture', '/metrics/posture?severity=High',
                 f'/metrics/posture?product_id={self.projects[0].id}', f'/metrics/posture?product_type_id={self.portfolio_ids[1]}']
        for user in (self.admin, self.viewer):
            for path in paths:
                with mock.patch.object(SLAService, 'breach_filter', staticmethod(retired_form)):
                    old_html = self._render(path, user)
                new_html = self._render(path, user)
                self.assertEqual(new_html, old_html, f'{user.id} {path}')
        # A viewer sees only the two granted projects; the admin sees all four.
        viewer_html = self._render('/metrics/posture', self.viewer)
        admin_html = self._render('/metrics/posture', self.admin)
        self.assertNotIn('gamma', viewer_html)
        self.assertIn('gamma', admin_html)

    def test_page_statement_bound_and_the_breach_test_is_a_join(self):
        self._login(self.admin)
        self.app.config['CACHE'].clear()
        with sql_counter.statements(db.engine) as seen:
            response = self.client.get('/metrics/posture')
        self.assertEqual(response.status_code, 200)
        self.assertLessEqual(len(seen), 20, 'statement count of one posture render (cache cleared)')
        breach_statements = [s for s in seen if 'sla_expiration_date <' in s]
        self.assertGreaterEqual(len(breach_statements), 3)      # snapshot, grades, earliest SLA dates
        for statement in breach_statements:
            self.assertIn('sla_enabled_pairs', statement)
            # No statement tests the policy as (project, severity) IN (subquery) any more.
            self.assertNotRegex(' '.join(statement.split()), r'\(n_environment\.product_id, n_finding\.severity\) IN')


if __name__ == '__main__':
    unittest.main()
