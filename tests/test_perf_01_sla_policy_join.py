"""PERF-01: the SLA policy predicate is one set, not three correlated subqueries per finding row.

- Equivalence: the old correlated expression (kept here as the reference) and ``SLAService.enabled_filter`` select
  the same findings for every combination of project / portfolio / instance policy (absent, enabled, disabled)
  across the five severities, plus a project without a portfolio and an environment without a project.
  Checked in WHERE, in a CASE count and as a SELECT column, the three shapes the call sites use.
- Parity per call site: each of the callers returns the same answer with the reference patched in as with
  the new predicate, on data where the answer is not trivially zero.
"""
import os
import sys
import unittest
from datetime import date, timedelta
from itertools import product as cartesian
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
STATES = (None, True, False)  # absent, enabled, disabled
# The instance policy is per severity, so the severity axis carries its three states.
INSTANCE = {"Critical": True, "High": False, "Medium": None, "Low": True, "Info": None}


def reference_enabled_filter(project_id_expr, severity_expr, pairs=None):
    """The pre-PERF-01 expression, verbatim: project > portfolio > instance, each a correlated scalar subquery.

    ``pairs`` is accepted and ignored: the call sites hand the derived table to ``enabled_filter`` since
    PERF-POSTURE-2, and the reference stays the correlated form whatever they join.
    """
    from sqlalchemy import select, func
    from models import NativeProject, SLAProjectConfig, SLAProductConfig, SLAInstanceConfig
    project_policy = select(SLAProjectConfig.enabled).where(
        SLAProjectConfig.product_id == project_id_expr,
        SLAProjectConfig.severity == severity_expr).correlate_except(SLAProjectConfig).scalar_subquery()
    portfolio_id = select(NativeProject.prod_type_id).where(
        NativeProject.id == project_id_expr).correlate_except(NativeProject).scalar_subquery()
    portfolio_policy = select(SLAProductConfig.enabled).where(
        SLAProductConfig.product_type_id == portfolio_id,
        SLAProductConfig.severity == severity_expr).correlate_except(SLAProductConfig).scalar_subquery()
    instance_policy = select(SLAInstanceConfig.enabled).where(
        SLAInstanceConfig.severity == severity_expr).correlate_except(SLAInstanceConfig).scalar_subquery()
    return func.coalesce(project_policy, portfolio_policy, instance_policy, False).is_(True)


class SlaPolicyJoinTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["CACHE"] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from models.native import (NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool,
                                   NativeFinding, SLAInstanceConfig, SLAProductConfig, SLAProjectConfig)
        self.db = db
        self.today = date.today()
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool); db.session.flush()

        # Migrations seed instance rows; this test owns them.
        db.session.query(SLAInstanceConfig).delete()
        for sev, state in INSTANCE.items():
            if state is not None:
                db.session.add(SLAInstanceConfig(severity=sev, days=30, enabled=state))

        def environment(project_id, name):
            env = NativeEnvironment(name=name, product_id=project_id)
            db.session.add(env); db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="t", scan_date=self.today)
            db.session.add(test); db.session.flush()
            return env, test

        self.project_ids, tests = [], []
        # One project per (project state, portfolio state); the instance state varies with the severity.
        for i, (p_state, t_state) in enumerate(cartesian(STATES, STATES)):
            portfolio = NativeProduct(name=f"portfolio-{i}")
            db.session.add(portfolio); db.session.flush()
            project = NativeProject(name=f"proj-{i}", prod_type_id=portfolio.id)
            db.session.add(project); db.session.flush()
            for sev in SEVERITIES:
                if p_state is not None:
                    db.session.add(SLAProjectConfig(product_id=project.id, severity=sev, days=7, enabled=p_state))
                if t_state is not None:
                    db.session.add(SLAProductConfig(product_type_id=portfolio.id, severity=sev, days=14,
                                                    enabled=t_state))
            self.project_ids.append(project.id)
            tests.append(environment(project.id, "Tag Release")[1])
        # Mixed: policies differ by severity inside one project and one portfolio.
        mixed_portfolio = NativeProduct(name="portfolio-mixed")
        db.session.add(mixed_portfolio); db.session.flush()
        mixed = NativeProject(name="proj-mixed", prod_type_id=mixed_portfolio.id)
        db.session.add(mixed); db.session.flush()
        db.session.add_all([
            SLAProjectConfig(product_id=mixed.id, severity="Critical", days=7, enabled=False),
            SLAProjectConfig(product_id=mixed.id, severity="Medium", days=7, enabled=True),
            SLAProductConfig(product_type_id=mixed_portfolio.id, severity="High", days=14, enabled=True),
            SLAProductConfig(product_type_id=mixed_portfolio.id, severity="Low", days=14, enabled=False),
        ])
        # A project with no portfolio, and an environment with no project: both fall to the instance policy.
        orphan = NativeProject(name="proj-no-portfolio", prod_type_id=None)
        db.session.add(orphan); db.session.flush()
        self.project_ids += [mixed.id, orphan.id]
        tests += [environment(mixed.id, "Tag Release")[1], environment(orphan.id, "Development")[1]]
        tests.append(environment(None, "Detached")[1])

        # Every test gets every severity, overdue and open, plus a lower-case severity no policy row spells.
        for test in tests:
            for sev in SEVERITIES + ("critical",):
                db.session.add(NativeFinding(
                    test_id=test.id, title=f"{sev} finding", severity=sev, date=self.today - timedelta(days=40),
                    active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                    sla_expiration_date=self.today - timedelta(days=3)))
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _selected(self, predicate):
        from models.native import NativeFinding, NativeTest, NativeEnvironment
        q = (self.db.session.query(NativeFinding.id)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id))
        return {r[0] for r in q.filter(predicate(NativeEnvironment.product_id, NativeFinding.severity))}

    # --- equivalence -----------------------------------------------------------------------------------------

    def test_same_findings_in_where(self):
        from services.sla_service import SLAService
        old = self._selected(reference_enabled_filter)
        new = self._selected(SLAService.enabled_filter)
        self.assertEqual(new, old)
        # Not trivially equal: some findings are in, some are out.
        from models.native import NativeFinding
        total = self.db.session.query(NativeFinding).count()
        self.assertTrue(0 < len(old) < total, (len(old), total))

    def test_every_combination_is_covered_and_agrees(self):
        """Per (project state, portfolio state, instance state): the expected value from the precedence rule."""
        from services.sla_service import SLAService
        from models.native import NativeFinding, NativeTest, NativeEnvironment
        rows = (self.db.session.query(NativeEnvironment.product_id, NativeFinding.severity,
                                      reference_enabled_filter(NativeEnvironment.product_id,
                                                               NativeFinding.severity).label("old"),
                                      SLAService.enabled_filter(NativeEnvironment.product_id,
                                                                NativeFinding.severity).label("new"))
                .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id).all())
        seen = set()
        for project_id, sev, old, new in rows:
            with self.subTest(project_id=project_id, severity=sev):
                self.assertIs(new, old)  # never NULL, never different
            if project_id in self.project_ids[:9] and sev in INSTANCE:
                p_state, t_state = list(cartesian(STATES, STATES))[self.project_ids.index(project_id)]
                i_state = INSTANCE[sev]
                expected = next((s for s in (p_state, t_state, i_state) if s is not None), False)
                self.assertIs(new, expected, (p_state, t_state, i_state))
                seen.add((p_state, t_state, i_state))
        self.assertEqual(seen, set(cartesian(STATES, STATES, STATES)))  # all 27

    def test_same_count_in_a_case(self):
        from sqlalchemy import case, func
        from services.sla_service import SLAService
        from models.native import NativeFinding, NativeTest, NativeEnvironment

        def count(predicate):
            return (self.db.session.query(func.count(case((predicate(NativeEnvironment.product_id,
                                                                     NativeFinding.severity), NativeFinding.id))))
                    .select_from(NativeFinding)
                    .outerjoin(NativeTest, NativeTest.id == NativeFinding.test_id)
                    .outerjoin(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id).scalar())
        self.assertEqual(count(SLAService.enabled_filter), count(reference_enabled_filter))

    def test_outer_n_product_join_does_not_leak_into_the_policy_set(self):
        # get_all_products-style queries already join n_product; the policy set must not correlate to it.
        from models.native import NativeFinding, NativeTest, NativeEnvironment, NativeProject
        from services.sla_service import SLAService

        def selected(predicate):
            q = (self.db.session.query(NativeFinding.id)
                 .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                 .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                 .join(NativeProject, NativeProject.id == NativeEnvironment.product_id))
            return {r[0] for r in q.filter(predicate(NativeEnvironment.product_id, NativeFinding.severity))}
        self.assertEqual(selected(SLAService.enabled_filter), selected(reference_enabled_filter))

    def _policy_scan_loops(self, predicate):
        """loops= of every plan node that reads an sla_* table, for the breach-style filter."""
        import re
        from sqlalchemy import text
        from sqlalchemy.dialects import postgresql
        from models.native import NativeFinding, NativeTest, NativeEnvironment
        q = (self.db.session.query(NativeFinding.id)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .filter(predicate(NativeEnvironment.product_id, NativeFinding.severity)))
        sql = str(q.statement.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))
        plan = [r[0] for r in self.db.session.execute(text("EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) " + sql))]
        loops = [int(m.group(1)) for line in plan if " on sla_" in line
                 for m in [re.search(r"loops=(\d+)", line)] if m]
        return loops, "\n".join(plan)

    def test_policy_tables_are_read_once_not_per_finding(self):
        from services.sla_service import SLAService
        old_loops, old_plan = self._policy_scan_loops(reference_enabled_filter)
        self.assertTrue(old_loops and max(old_loops) > 1, old_plan)  # the reference is per row: the check can tell
        new_loops, new_plan = self._policy_scan_loops(SLAService.enabled_filter)
        self.assertTrue(new_loops, new_plan)
        self.assertEqual(set(new_loops), {1}, new_plan)

    # --- parity per call site --------------------------------------------------------------------------------

    def _both(self, call):
        """call() with the reference expression patched in, then with the new one."""
        from services.sla_service import SLAService
        with mock.patch.object(SLAService, "enabled_filter", staticmethod(reference_enabled_filter)):
            old = call()
        self.db.session.rollback()
        new = call()
        return old, new

    def _service(self):
        return self.app.config.get("FINDINGS_SERVICE") or self.app.config["DOJO_SERVICE"]

    def test_findings_breached_only(self):  # findings_service._build_findings_query
        def ids():
            rows, _total = self._service().get_all_findings(page=1, per_page=1000, breached_only=True)
            return sorted(r["id"] for r in rows)
        old, new = self._both(ids)
        self.assertEqual(new, old)
        self.assertTrue(old)

    def test_all_products_breach_count(self):  # findings_service.get_all_products
        def counts():
            return sorted((p["info"]["id"], repr(p)) for p in self._service().get_all_products(product_ids=self.project_ids))
        old, new = self._both(counts)
        self.assertEqual(new, old)
        breaches = [p["stats"]["breaches"] for p in self._service().get_all_products(product_ids=self.project_ids)]
        self.assertTrue(any(breaches), breaches)

    def test_developer_products_breach_count(self):  # findings_service.get_developer_products
        def counts():
            return sorted((p["info"]["id"], repr(p)) for p in self._service().get_developer_products(self.project_ids))
        old, new = self._both(counts)
        self.assertEqual(new, old)
        breaches = [p["stats"]["breaches"] for p in self._service().get_developer_products(self.project_ids)]
        self.assertTrue(any(breaches), breaches)

    def test_project_stats(self):  # findings_service.get_project_stats
        for pid in self.project_ids:
            with self.subTest(project_id=pid):
                old, new = self._both(lambda: self._service().get_project_stats(pid))
                self.assertEqual(new, old)

    def test_findings_summaries_do_not_depend_on_the_policy_predicate(self):
        # findings_service.get_findings_summary_stats / get_findings_summary_totals
        # The row-level summary that selected the predicate as a column (`sla_enabled`) is gone; the two aggregate
        # summaries that replaced it carry no SLA predicate, and must answer the same whichever one is in place.
        def summaries():
            service = self._service()
            return (service.get_findings_summary_stats(exclude_out_of_development=False),
                    service.get_findings_summary_totals(exclude_out_of_development=False))
        old, new = self._both(summaries)
        self.assertEqual(new, old)
        self.assertTrue(old[0]["active"] and old[1]["active"], old)

    def test_metrics_flow_due_rows(self):  # metrics_flow_service._sla_due_rows
        from services.metrics_flow_service import _sla_due_rows

        def rows():
            return sorted(tuple(r) for r in _sla_due_rows(self.db.session, self.today - timedelta(days=30),
                                                          self.today + timedelta(days=30)).all())
        old, new = self._both(rows)
        self.assertEqual(new, old)
        self.assertTrue(old)

    def test_metrics_snapshot(self):  # metrics_snapshot_service._measures
        from services.metrics_snapshot_service import compute_snapshot

        def snap():
            s = compute_snapshot(self.db.session, today=self.today)
            return s["totals"], s["rows"]
        old, new = self._both(snap)
        self.assertEqual(new, old)
        self.assertTrue(old[0].get("breaches"), old[0])

    def test_posture_next_actions(self):  # routes/dashboard._posture_next_actions
        from routes.dashboard import _posture_next_actions
        from services.metrics_snapshot_service import compute_snapshot
        snapshot = compute_snapshot(self.db.session, today=self.today)

        def actions():
            with self.app.test_request_context("/metrics/posture"):
                return _posture_next_actions(snapshot, {}, "project")
        old, new = self._both(actions)
        self.assertEqual(new, old)
        self.assertTrue(any("SLA" in a["text"] and "No SLA target date" not in a["target_date"] for a in old), old)


if __name__ == "__main__":
    unittest.main()
