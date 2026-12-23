"""MCON-01: the open backlog, counted the way the findings list counts it.

Pins the Executive defects the snapshot replaces: the severity select changed
no number, an environment selection left the headline project-wide, and the
environment table counted SLA breaches without the policy check the findings
list's ``breached=true`` applies.
"""
import os
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from app import create_app
from models import db
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool,
    NativeFinding, NativeVulnIntel, SLAInstanceConfig,
)
from services.metrics_snapshot_service import compute_snapshot, SEVERITIES

TODAY = date(2026, 9, 25)


class ComputeSnapshotTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()

        portfolio = NativeProduct(name="Snap Portfolio")
        db.session.add(portfolio); db.session.flush()
        self.alpha = NativeProject(name="alpha", prod_type_id=portfolio.id)
        self.beta = NativeProject(name="beta", prod_type_id=portfolio.id)
        db.session.add_all([self.alpha, self.beta]); db.session.flush()
        self.alpha_dev = NativeEnvironment(name="Development", product_id=self.alpha.id)
        self.alpha_rel = NativeEnvironment(name="Tag Release", product_id=self.alpha.id)
        self.beta_dev = NativeEnvironment(name="Development", product_id=self.beta.id)
        db.session.add_all([self.alpha_dev, self.alpha_rel, self.beta_dev]); db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool); db.session.flush()
        self.tests = {}
        for env in (self.alpha_dev, self.alpha_rel, self.beta_dev):
            t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="t", scan_date=TODAY)
            db.session.add(t); db.session.flush()
            self.tests[env.id] = t
        # SLA policy on for every severity except Low. Migrations seed the
        # instance rows, so set them rather than insert.
        for sev, enabled in (('Critical', True), ('High', True), ('Medium', True), ('Low', False)):
            row = db.session.query(SLAInstanceConfig).filter_by(severity=sev).first()
            if row is None:
                row = SLAInstanceConfig(severity=sev, days=30)
                db.session.add(row)
            row.enabled = enabled
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _f(self, env, severity="High", *, age=5, overdue=False, cve=None, **flags):
        fields = dict(test_id=self.tests[env.id].id, title=f"{severity} {age}", severity=severity,
                      date=TODAY - timedelta(days=age), active=True, false_p=False,
                      duplicate=False, out_of_scope=False, risk_accepted=False, cve=cve,
                      sla_expiration_date=TODAY - timedelta(days=1) if overdue else TODAY + timedelta(days=10))
        fields.update(flags)
        f = NativeFinding(**fields)
        db.session.add(f); db.session.flush()
        return f

    def _snap(self, **kw):
        kw.setdefault('today', TODAY)
        return compute_snapshot(db.session, **kw)

    def test_counts_only_the_robust_active_backlog(self):
        self._f(self.alpha_dev, "Critical")
        self._f(self.alpha_dev, "High", false_p=True)
        self._f(self.alpha_dev, "High", risk_accepted=True)
        self._f(self.alpha_dev, "High", duplicate=True)
        self._f(self.alpha_dev, "Medium", active=False)
        db.session.commit()

        totals = self._snap()['totals']
        self.assertEqual((totals['active'], totals['critical'], totals['high']), (1, 1, 0))

    def test_severity_selection_changes_every_number(self):
        """The Executive severity select changed nothing; here it narrows all."""
        self._f(self.alpha_dev, "Critical", overdue=True, risk_level='urgent')
        self._f(self.alpha_dev, "High", overdue=True, age=100)
        self._f(self.beta_dev, "High")
        db.session.commit()

        crit = self._snap(severity="critical")
        self.assertEqual(crit['totals']['active'], 1)
        self.assertEqual(crit['totals']['breaches'], 1)
        self.assertEqual(crit['totals']['urgent'], 1)
        self.assertEqual(crit['totals']['aging']['90+'], 0)
        self.assertEqual([r['name'] for r in crit['rows']], ['alpha'])
        high = self._snap(severity="High")['totals']
        self.assertEqual((high['active'], high['breaches'], high['aging']['90+']), (2, 1, 1))

    def test_environment_selection_narrows_the_headline_too(self):
        self._f(self.alpha_dev, "High")
        self._f(self.alpha_rel, "High")
        self._f(self.alpha_rel, "Critical")
        db.session.commit()

        snap = self._snap(environment_id=self.alpha_rel.id, group_by='environment')
        self.assertEqual(snap['totals']['active'], 2)
        self.assertEqual([r['name'] for r in snap['rows']], ['Tag Release'])

    def test_a_breach_needs_an_enabled_sla_policy(self):
        """The list's breached=true applies the policy; the old environment
        table did not, so it reported breaches the list could not show."""
        self._f(self.alpha_dev, "Low", overdue=True)
        self._f(self.alpha_dev, "Medium", overdue=True)
        db.session.commit()

        totals = self._snap()['totals']
        self.assertEqual(totals['breaches'], 1)
        self.assertEqual(totals['breaches_by_severity'], {
            'critical': 0, 'high': 0, 'medium': 1, 'low': 0, 'info': 0})

    def test_kev_and_exploitable_come_from_the_live_intel_table(self):
        db.session.add(NativeVulnIntel(cve='CVE-2026-0001', kev_listed=True, epss_score=0.02))
        db.session.add(NativeVulnIntel(cve='CVE-2026-0002', kev_listed=False, epss_score=0.5))
        # The finding's own copied columns claim KEV; the live table does not.
        self._f(self.alpha_dev, cve='CVE-2026-0003', kev_listed=True, epss_score=0.9)
        self._f(self.alpha_dev, cve='CVE-2026-0001')
        self._f(self.alpha_dev, cve='CVE-2026-0002')
        db.session.commit()

        totals = self._snap()['totals']
        self.assertEqual((totals['kev'], totals['exploitable']), (1, 2))

    def test_aging_uses_the_findings_list_boundaries(self):
        for age in (0, 30, 31, 60, 61, 90, 91):
            self._f(self.alpha_dev, age=age)
        db.session.commit()

        self.assertEqual(self._snap()['totals']['aging'],
                         {'0-30': 2, '30-60': 2, '60-90': 2, '90+': 1})

    def test_totals_equal_the_sum_of_the_rows(self):
        self._f(self.alpha_dev, "Critical", overdue=True)
        self._f(self.alpha_rel, "High", age=70)
        self._f(self.beta_dev, "Medium", overdue=True, risk_level='urgent')
        self._f(self.beta_dev, "Low", age=200)
        db.session.commit()

        for group_by in ('project', 'environment'):
            snap = self._snap(group_by=group_by)
            for key in ('active', 'urgent', 'kev', 'exploitable', 'breaches') + SEVERITIES:
                self.assertEqual(snap['totals'][key], sum(r[key] for r in snap['rows']),
                                 f'{group_by}:{key}')
            for bucket, value in snap['totals']['aging'].items():
                self.assertEqual(value, sum(r['aging'][bucket] for r in snap['rows']))

    def test_rows_are_ordered_by_risk_not_by_name(self):
        """The Executive table was alphabetical: its first row was a project
        with nothing open."""
        self._f(self.alpha_dev, "Low")
        self._f(self.beta_dev, "Critical", overdue=True)
        db.session.commit()

        self.assertEqual([r['name'] for r in self._snap()['rows']], ['beta', 'alpha'])

    def test_an_empty_scope_sees_nothing_and_none_sees_everything(self):
        self._f(self.alpha_dev)
        self._f(self.beta_dev)
        db.session.commit()

        self.assertEqual(self._snap(project_ids=[])['totals']['active'], 0)
        self.assertEqual(self._snap(project_ids=[])['rows'], [])
        self.assertEqual(self._snap(project_ids=[self.beta.id])['totals']['active'], 1)
        self.assertEqual(self._snap(project_ids=None)['totals']['active'], 2)

    def test_unknown_grouping_is_refused(self):
        with self.assertRaises(ValueError):
            self._snap(group_by='team')


class TestThreatIntelLabelsAndSeparation(unittest.TestCase):
    """MTQ-07: Separating KEV from High EPSS probability indicators."""

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        portfolio = NativeProduct(name="Threat Intel Portfolio")
        db.session.add(portfolio)
        db.session.flush()

        self.project = NativeProject(name="intel-api", prod_type_id=portfolio.id)
        db.session.add(self.project)
        db.session.flush()

        self.env = NativeEnvironment(name="Production", product_id=self.project.id)
        db.session.add(self.env)
        db.session.flush()

        self.tool = NativeScanTool(name="Trivy Scan")
        db.session.add(self.tool)
        db.session.flush()

        self.test = NativeTest(
            environment_id=self.env.id,
            scan_tool_id=self.tool.id,
            title="Scan",
            scan_date=TODAY
        )
        db.session.add(self.test)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _f(self, title, severity="High", cve=None):
        f = NativeFinding(
            test_id=self.test.id,
            title=title,
            severity=severity,
            date=TODAY - timedelta(days=5),
            active=True,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            risk_accepted=False,
            verified=True,
            cve=cve
        )
        db.session.add(f)
        db.session.flush()
        return f

    def test_threat_intel_four_states_and_reconciliation(self):
        """KEV-only, EPSS-only, both, and no-intel states are accurately segregated."""
        # Intel 1: KEV only (epss below 0.1 cutoff)
        db.session.add(NativeVulnIntel(cve='CVE-KEV-ONLY', kev_listed=True, epss_score=0.02))
        # Intel 2: High EPSS only (not KEV listed)
        db.session.add(NativeVulnIntel(cve='CVE-EPSS-ONLY', kev_listed=False, epss_score=0.75))
        # Intel 3: Both KEV and High EPSS
        db.session.add(NativeVulnIntel(cve='CVE-BOTH', kev_listed=True, epss_score=0.88))
        # Intel 4: Neither (low EPSS and not KEV)
        db.session.add(NativeVulnIntel(cve='CVE-NEITHER', kev_listed=False, epss_score=0.01))

        f_kev = self._f("Finding KEV only", cve='CVE-KEV-ONLY')
        f_epss = self._f("Finding EPSS only", cve='CVE-EPSS-ONLY')
        f_both = self._f("Finding Both", cve='CVE-BOTH')
        f_neither = self._f("Finding Neither", cve='CVE-NEITHER')
        f_no_intel = self._f("Finding No Intel", cve=None)
        db.session.commit()

        snap = compute_snapshot(db.session, today=TODAY)
        totals = snap['totals']

        # Verify distinct signals
        self.assertEqual(totals['kev'], 2, "KEV total must be exactly 2 (f_kev and f_both)")
        self.assertEqual(totals['high_epss'], 2, "High EPSS total must be exactly 2 (f_epss and f_both)")
        self.assertEqual(totals['kev_only'], 1)
        self.assertEqual(totals['high_epss_only'], 1)
        self.assertEqual(totals['kev_and_epss'], 1)
        self.assertEqual(totals['no_intel'], 1)

        # Reconcile deduplicated union: no double counting
        self.assertEqual(totals['exploitable'], 3,
                         "Combined priority union must be 3 without double-counting the overlap")
        self.assertEqual(totals['kev_only'] + totals['high_epss_only'] + totals['kev_and_epss'],
                         totals['exploitable'])

        # Context metadata
        self.assertIn('epss_threshold', snap)
        self.assertAlmostEqual(snap['epss_threshold'], 0.1)

    def test_findings_service_filters_distinguish_kev_and_epss(self):
        """FindingsService filters correctly drill down into KEV-only and High EPSS-only sets."""
        from services.findings_service import FindingsService
        db.session.add(NativeVulnIntel(cve='CVE-K1', kev_listed=True, epss_score=0.02))
        db.session.add(NativeVulnIntel(cve='CVE-E1', kev_listed=False, epss_score=0.6))
        db.session.add(NativeVulnIntel(cve='CVE-B1', kev_listed=True, epss_score=0.9))

        f1 = self._f("F1", cve='CVE-K1')
        f2 = self._f("F2", cve='CVE-E1')
        f3 = self._f("F3", cve='CVE-B1')
        db.session.commit()

        fs = FindingsService(session=db.session)

        # Drilldown with kev=True (all KEV)
        kev_res = fs.get_all_findings(kev=True)
        kev_ids = {f['id'] for f in kev_res}
        self.assertEqual(kev_ids, {f1.id, f3.id})

        # Drilldown with high_epss=True (all High EPSS)
        epss_res = fs.get_all_findings(high_epss=True)
        epss_ids = {f['id'] for f in epss_res}
        self.assertEqual(epss_ids, {f2.id, f3.id})

        # Exclusive drilldown with kev_only=True (KEV without High EPSS)
        kev_only_res = fs.get_all_findings(kev_only=True)
        self.assertEqual({f['id'] for f in kev_only_res}, {f1.id})

        # Exclusive drilldown with high_epss_only=True (High EPSS without KEV)
        epss_only_res = fs.get_all_findings(high_epss_only=True)
        self.assertEqual({f['id'] for f in epss_only_res}, {f2.id})


if __name__ == '__main__':
    unittest.main()
