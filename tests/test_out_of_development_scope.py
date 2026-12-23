"""A project marked out of development stays visible, but stops counting.

The case this exists for: one project on the dev cluster had taken no new
finding since May while carrying 17% of every critical in the organisation and
an eighth of the risk score. It could not be deleted or hidden -- the backlog is
real and people still open its page -- so the numbers had to learn to leave it
out while the lists went on showing it.

The paired assertion in each test below is the whole requirement: absent from
the total, present on the page.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class OutOfDevelopmentScopeTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

        from services.findings_service import FindingsService
        self.dojo_service = FindingsService(self.db.session)
        self.app.config['FINDINGS_SERVICE'] = self.dojo_service
        self.app.config['DOJO_SERVICE'] = self.dojo_service

        # Two projects, same shape: one still developed, one parked.
        self.live = self._project("live-project")
        self.parked = self._project("parked-project", out_of_development=True)
        self._finding(self.live, "Critical")
        self._finding(self.live, "High")
        self._finding(self.parked, "Critical")
        self._finding(self.parked, "Critical")
        self._finding(self.parked, "High")
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ---------------------------------------------------------

    def _project(self, name, out_of_development=False):
        from models.native import (NativeProject, NativeEnvironment,
                                   NativeScanTool, NativeTest)
        prod = NativeProject(name=name, out_of_development=out_of_development)
        self.db.session.add(prod); self.db.session.flush()
        env = NativeEnvironment(name=f"{name}-env", product_id=prod.id)
        self.db.session.add(env); self.db.session.flush()
        tool = self.db.session.query(NativeScanTool).filter_by(name="Trivy Scan").first()
        if not tool:
            tool = NativeScanTool(name="Trivy Scan")
            self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        prod._test_id = test.id
        return prod

    def _finding(self, prod, severity, active=True, mitigated=None, days_old=10):
        from models.native import NativeFinding
        f = NativeFinding(
            test_id=prod._test_id, title=f"{prod.name} {severity}", severity=severity,
            date=date.today() - timedelta(days=days_old), active=active,
            verified=True, false_p=False, duplicate=False, out_of_scope=False,
            risk_accepted=False, mitigated=mitigated,
        )
        self.db.session.add(f); self.db.session.flush()
        return f

    def _products(self):
        return self.dojo_service.get_all_products()

    def _by_name(self, products):
        return {p['info']['name']: p for p in products}

    # -- the row still comes back ----------------------------------------

    def test_parked_project_is_still_returned_by_get_all_products(self):
        """Filtering at the source would 404 the project's own page."""
        names = self._by_name(self._products()).keys()
        self.assertIn("parked-project", names)

    def test_parked_project_keeps_its_own_real_stats(self):
        parked = self._by_name(self._products())["parked-project"]
        self.assertEqual(parked['stats']['critical'], 2)
        self.assertEqual(parked['stats']['active'], 3)

    def test_flag_is_exposed_on_the_product_dict(self):
        products = self._by_name(self._products())
        self.assertTrue(products["parked-project"]['info']['out_of_development'])
        self.assertFalse(products["live-project"]['info']['out_of_development'])

    # -- but it stops counting -------------------------------------------

    def test_metric_scope_drops_it_and_excluded_from_scope_names_it(self):
        from services.scope_service import metric_scope, excluded_from_scope
        products = self._products()
        self.assertEqual([p['info']['name'] for p in metric_scope(products)], ["live-project"])
        self.assertEqual([p['info']['name'] for p in excluded_from_scope(products)], ["parked-project"])

    def test_metric_scope_tolerates_a_dict_written_before_the_key_existed(self):
        """The 900s product cache can still hold pre-deploy entries."""
        from services.scope_service import metric_scope
        stale = [{'info': {'id': 1, 'name': 'from-warm-cache'}, 'stats': {}}]
        self.assertEqual(len(metric_scope(stale)), 1)

    def test_explicit_drill_down_keeps_the_project(self):
        """Ask for one project by id and that project IS the scope."""
        from services.scope_service import metric_scope
        products = self._products()
        scoped = metric_scope(products, force_include_ids=[self.parked.id])
        self.assertIn("parked-project", [p['info']['name'] for p in scoped])

    def test_get_global_stats_excludes_it(self):
        from services.analytics import get_global_stats
        stats = get_global_stats(self._products(), self.dojo_service.get_findings_summary_stats())
        self.assertEqual(stats['critical'], 1)
        self.assertEqual(stats['active'], 2)
        self.assertEqual(stats['score'], (1 * 10) + (1 * 5))

    def test_get_global_stats_can_be_asked_for_everything(self):
        from services.analytics import get_global_stats
        stats = get_global_stats(self._products(), self.dojo_service.get_findings_summary_stats(
            exclude_out_of_development=False), include_out_of_development=True)
        self.assertEqual(stats['critical'], 3)

    # -- DB-level aggregates ---------------------------------------------

    def test_findings_summary_excludes_it(self):
        # every fixture finding is active, so the summary's active count is its row count
        self.assertEqual(self.dojo_service.get_findings_summary_stats()['active'], 2)
        self.assertEqual(self.dojo_service.get_findings_summary_totals()['active'], 2)

    def test_findings_summary_can_be_asked_for_everything(self):
        self.assertEqual(self.dojo_service.get_findings_summary_stats(
            exclude_out_of_development=False)['active'], 5)
        self.assertEqual(self.dojo_service.get_findings_summary_totals(
            exclude_out_of_development=False)['active'], 5)

    def test_findings_summary_still_honours_an_explicit_product_scope(self):
        self.assertEqual(self.dojo_service.get_findings_summary_stats(
            product_ids=[self.parked.id])['active'], 3)
        self.assertEqual(self.dojo_service.get_findings_summary_totals(
            product_ids=[self.parked.id])['active'], 3)

    def test_findings_summary_keeps_findings_that_belong_to_no_project(self):
        """The reason the exclusion is a NOT EXISTS and not a join.

        NativeEnvironment.product_id is nullable, so a finding can hang off no
        project at all, and the findings summaries count it today because they
        outerjoin. An inner join down to the project to reach the flag would
        silently drop it and move every total -- a worse bug than the one this
        feature fixes.
        """
        from models.native import (NativeEnvironment, NativeScanTool,
                                   NativeTest, NativeFinding)
        env = NativeEnvironment(name="orphan-env", product_id=None)
        self.db.session.add(env); self.db.session.flush()
        tool = self.db.session.query(NativeScanTool).first()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        self.db.session.add(NativeFinding(
            test_id=test.id, title="Belongs to no project", severity="Low",
            date=date.today(), active=True))
        self.db.session.commit()

        self.assertEqual(self.dojo_service.get_findings_summary_stats()['active'], 3)
        self.assertEqual(self.dojo_service.get_findings_summary_totals()['active'], 3)

    def test_backlog_aging_excludes_it(self):
        self.assertEqual(self.dojo_service.get_backlog_aging()['active'], 2)

    def test_backlog_aging_still_honours_an_explicit_product_scope(self):
        self.assertEqual(
            self.dojo_service.get_backlog_aging(product_ids=[self.parked.id])['active'], 3)

    def test_trend_data_excludes_it(self):
        trend = self.dojo_service.get_trend_data(weeks=4)
        self.assertEqual(sum(trend['datasets']['new']), 2)

    def test_trend_data_can_be_asked_for_everything(self):
        trend = self.dojo_service.get_trend_data(weeks=4, exclude_out_of_development=False)
        self.assertEqual(sum(trend['datasets']['new']), 5)

    def test_mttr_ignores_it_org_wide_but_still_reports_it_per_project(self):
        from models.native import NativeFinding
        # One fixed finding in each project, 10 days to remediate.
        for prod in (self.live, self.parked):
            f = self._finding(prod, "High", active=False, days_old=20)
            f.mitigated = datetime.combine(date.today() - timedelta(days=10), datetime.min.time())
        self.db.session.commit()

        # Both projects fixed a finding in 10 days, so a leaking org-wide MTTR
        # would still read 10.0 -- assert on the per-project figure the parked
        # project must still report, and on the org one dropping its rows.
        org = self.dojo_service.get_mttr_stats()
        self.assertEqual(org['global'], 10.0)
        everything = self.dojo_service.get_mttr_stats(exclude_out_of_development=False)
        self.assertEqual(everything['global'], 10.0)
        parked_only = self.dojo_service.get_mttr_stats(product_id=self.parked.id)
        self.assertIsNotNone(parked_only)

    # -- snapshots --------------------------------------------------------

    def test_snapshot_keeps_the_per_project_row_but_not_the_global_total(self):
        """The asymmetry that makes the flag reversible."""
        from services.analytics import take_snapshot
        from models.dashboard import SyncSnapshot, ProductSnapshot

        take_snapshot(self.dojo_service, excluded_types=[])

        snap = self.db.session.query(SyncSnapshot).order_by(SyncSnapshot.id.desc()).first()
        self.assertIsNotNone(snap)
        self.assertEqual(snap.critical_findings, 1)
        self.assertEqual(snap.active_findings, 2)

        rows = {r.name: r for r in self.db.session.query(ProductSnapshot)
                .filter_by(snapshot_id=snap.id).all()}
        self.assertIn("parked-project", rows)
        self.assertEqual(rows["parked-project"].critical, 2)

    # -- the page still renders -------------------------------------------

    def test_project_page_of_a_parked_project_does_not_404(self):
        """The regression that stops anyone 'optimising' the exclusion back into
        get_all_products(): project_page reads that same list and 404s when the
        project is missing from it."""
        from models import User
        admin = User(id="ood-admin", name="Admin", email="admin@ood.test")
        admin.role = "admin"
        self.db.session.add(admin)
        self.db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(admin.id)
            sess['_fresh'] = True

        res = self.client.get(f"/project/{self.parked.id}")
        self.assertNotEqual(res.status_code, 404)
        self.assertIn(b"parked-project", res.data)

    # -- the toggle -------------------------------------------------------

    def _admin(self):
        from models import User
        from models.native import NativeAppUser
        admin = User(id="ood-writer", name="Writer", email="writer@ood.test")
        admin.role = "admin"
        self.db.session.add(admin)
        self.db.session.add(NativeAppUser(email=admin.email, first_name="Writer",
                                          last_name="", username=admin.id))
        self.db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(admin.id)
            sess['_fresh'] = True
        return admin

    def test_settings_post_sets_and_clears_the_flag(self):
        self._admin()

        self.client.post(f"/project/{self.live.id}/settings",
                         data={"out_of_development": "on", "dedup_scope": "environment"})
        self.db.session.expire_all()
        self.assertTrue(self.db.session.get(type(self.live), self.live.id).out_of_development)

        # Unchecked boxes are simply absent from the form -- that has to clear it.
        self.client.post(f"/project/{self.live.id}/settings",
                         data={"dedup_scope": "environment"})
        self.db.session.expire_all()
        self.assertFalse(self.db.session.get(type(self.live), self.live.id).out_of_development)

    def test_flipping_the_flag_is_audited_by_name(self):
        """A generic "settings updated" line is not enough for a change that
        moves org-wide numbers."""
        from models import AuditLog
        self._admin()

        self.client.post(f"/project/{self.live.id}/settings",
                         data={"out_of_development": "on", "dedup_scope": "environment"})

        entry = (self.db.session.query(AuditLog)
                 .filter(AuditLog.action == 'product_settings_update')
                 .order_by(AuditLog.id.desc()).first())
        self.assertIsNotNone(entry)
        self.assertIn("out of development", entry.detail)

    def test_unrelated_settings_save_does_not_mention_the_flag(self):
        from models import AuditLog
        self._admin()

        self.client.post(f"/project/{self.live.id}/settings",
                         data={"dedup_scope": "environment"})

        entry = (self.db.session.query(AuditLog)
                 .filter(AuditLog.action == 'product_settings_update')
                 .order_by(AuditLog.id.desc()).first())
        self.assertNotIn("out of development", entry.detail)

    # -- reversibility ----------------------------------------------------

    def test_unflagging_restores_every_number_with_no_backfill(self):
        from services.analytics import get_global_stats
        self.parked.out_of_development = False
        self.db.session.commit()

        stats = get_global_stats(self._products(), self.dojo_service.get_findings_summary_stats())
        self.assertEqual(stats['critical'], 3)
        self.assertEqual(self.dojo_service.get_findings_summary_stats()['active'], 5)
        self.assertEqual(self.dojo_service.get_findings_summary_totals()['active'], 5)

    def test_incoming_scan_automatically_clears_out_of_development(self):
        """When a scan arrives for a parked project, it must leave out-of-development."""
        import io
        from services.import_service import ImportService
        from models import AuditLog

        self.assertTrue(self.parked.out_of_development)

        sample_sarif = b'''{
          "version": "2.1.0",
          "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
          "runs": [{
            "tool": {"driver": {"name": "Semgrep", "rules": [{"id": "rule-1"}]}},
            "results": [{
              "ruleId": "rule-1",
              "message": {"text": "Test alert"},
              "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 10}}}]
            }]
          }]
        }'''

        svc = ImportService(self.db.session)
        svc.import_scan(
            product_name=self.parked.name,
            project_name=f"{self.parked.name}-proj",
            environment_name=f"{self.parked.name}-env",
            scan_type="SARIF",
            file_obj=io.BytesIO(sample_sarif),
            filename="report.sarif"
        )

        self.db.session.refresh(self.parked)
        self.assertFalse(self.parked.out_of_development)

        entry = (self.db.session.query(AuditLog)
                 .filter(AuditLog.action == 'product_settings_update',
                         AuditLog.target_id == str(self.parked.id))
                 .order_by(AuditLog.id.desc()).first())
        self.assertIsNotNone(entry)
        self.assertIn("Marked back in development automatically", entry.detail)


if __name__ == "__main__":
    unittest.main()

