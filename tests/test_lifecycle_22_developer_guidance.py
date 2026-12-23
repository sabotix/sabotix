"""Lifecycle-22 — the developer guidance on the project and finding pages.

Guidance that is wrong is worse than no guidance: a developer reads "Urgent
starts at 700" or "this finding closed on <date>" and acts on it. So these are
render tests against the real routes, not template syntax checks — a syntax
check happily compiles `{{ finding.mitigated }}` on a dict that has no such key
and renders an empty string, which is exactly how the mitigation date and the
"Mitigated" label went missing in the first delivery.

Two things are pinned here:

1. The inactive-finding card reads `mitigated_date` (the key
   dojo_service.get_finding_by_id actually returns), so a mitigated finding is
   labelled Mitigated and shows the date it was verified.
2. The risk thresholds and the internet-exposure weight quoted in the guidance
   come from the prioritization engine that scored the product, not from
   hardcoded copies of the shipped defaults — both are admin-configurable, and
   a retuned engine must not leave the guide quoting numbers the scoring no
   longer uses.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class DeveloperGuidanceTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db, User
        self.db = _db

        from models.native import (
            NativeAppUser, NativeProduct, NativeProject, NativeEngagement,
            NativeEnvironment, NativeScanTool, NativeTest,
        )

        self.admin = User(id="admin-guide", name="Admin", email="admin@guide.test")
        self.admin.role = "admin"
        self.db.session.add(self.admin)
        self.db.session.flush()
        self.db.session.add(NativeAppUser(email=self.admin.email, first_name="Admin",
                                          last_name="", username=self.admin.id))

        pt = NativeProduct(name="Guide Portfolio")
        self.db.session.add(pt); self.db.session.flush()
        self.prod = NativeProject(name="Guide Product", prod_type_id=pt.id)
        self.db.session.add(self.prod); self.db.session.flush()
        eng = NativeEngagement(name="Guide Engagement", product_id=self.prod.id)
        self.db.session.add(eng); self.db.session.flush()
        self.env = NativeEnvironment(name="Tag Release", project_id=eng.id,
                                     product_id=self.prod.id)
        self.db.session.add(self.env); self.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        self.db.session.add(tool); self.db.session.flush()
        self.test_obj = NativeTest(environment_id=self.env.id, scan_tool_id=tool.id,
                                   title="Trivy Scan", scan_date=date.today())
        self.db.session.add(self.test_obj)
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    def _finding(self, **overrides):
        from models.native import NativeFinding
        fields = dict(
            test_id=self.test_obj.id, title="CVE-2026-34486", severity="High",
            date=date.today() - timedelta(days=10), active=True, verified=True,
            false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
            component_name="tomcat-embed-core", component_version="11.0.24",
        )
        fields.update(overrides)
        f = NativeFinding(**fields)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    def _retuned_engine(self):
        """An engine deliberately scored nothing like the shipped defaults
        (700/450/200, internet_accessible 15), so a template still quoting the
        defaults cannot accidentally pass."""
        from models.native import (
            NativePrioritizationEngine, NativeProjectPrioritizationEngine,
        )
        engine = NativePrioritizationEngine(
            name="Retuned Engine",
            weights={'severity': 20, 'exploitability': 20, 'criticality': 12,
                     'data_classification': 10, 'compliance': 8, 'environment': 2,
                     'has_auth': 5, 'external_audience': 3,
                     'internet_accessible': 20},
            risk_thresholds={'urgent': 910, 'needs_action': 640, 'medium': 310},
        )
        self.db.session.add(engine); self.db.session.flush()
        self.db.session.add(NativeProjectPrioritizationEngine(
            product_id=self.prod.id, engine_id=engine.id))
        self.db.session.commit()
        return engine

    # -- the mitigation date and label -------------------------------------

    def test_a_mitigated_finding_is_labelled_mitigated_with_its_date(self):
        """The remediation card's whole point on a closed finding is saying
        when the scanner confirmed the fix."""
        self._login()
        f = self._finding(active=False, mitigated=datetime(2026, 7, 14, 9, 0))

        body = self.client.get(f"/finding/{f.id}").get_data(as_text=True)

        self.assertIn("Finding is Inactive (Mitigated)", body)
        self.assertIn("Resolved and verified by scanner re-scan on Jul 14, 2026", body)

    def test_a_mitigated_finding_is_not_described_as_merely_closed(self):
        """Reading a key the finding dict does not have degrades silently to
        the dateless generic branch — this is the shape of that failure."""
        self._login()
        f = self._finding(active=False, mitigated=datetime(2026, 7, 14, 9, 0))

        body = self.client.get(f"/finding/{f.id}").get_data(as_text=True)

        self.assertNotIn("Finding is Inactive (Closed)", body)
        self.assertNotIn("This finding is inactive and does not impact active risk metrics.", body)

    def test_an_active_finding_gets_the_remediation_steps_instead(self):
        self._login()
        f = self._finding()

        body = self.client.get(f"/finding/{f.id}").get_data(as_text=True)

        self.assertIn("How to Resolve This Vulnerability", body)
        self.assertIn('Why is there no manual "Mark Fixed" button?', body)
        self.assertNotIn("Finding is Inactive", body)

    # -- configurable thresholds and weights -------------------------------

    def test_the_finding_guide_quotes_this_products_own_thresholds(self):
        self._login()
        self._retuned_engine()
        f = self._finding()

        body = self.client.get(f"/finding/{f.id}").get_data(as_text=True)

        self.assertIn("&ge; 910 or CISA KEV", body)
        self.assertIn("&ge; 640", body)
        self.assertIn("&ge; 310", body)
        self.assertIn("Internet Accessibility (20% weight)", body)

    def test_the_finding_guide_does_not_quote_the_shipped_defaults(self):
        self._login()
        self._retuned_engine()
        f = self._finding()

        body = self.client.get(f"/finding/{f.id}").get_data(as_text=True)

        self.assertNotIn("&ge; 700 or CISA KEV", body)
        self.assertNotIn("Internet Accessibility (15% weight)", body)

    def test_the_project_guide_quotes_this_products_own_thresholds(self):
        self._login()
        self._retuned_engine()
        self._finding()

        body = self.client.get(f"/project/{self.prod.id}").get_data(as_text=True)

        self.assertIn("Urgent &ge; 910 / KEV", body)
        self.assertIn("Needs Action &ge; 640", body)
        self.assertIn("(20% of the score)", body)
        self.assertNotIn("Urgent &ge; 700 / KEV", body)

    def test_with_no_engine_configured_the_guide_falls_back_to_the_defaults(self):
        """A product with no engine scores 0/'low'; the defaults are still the
        honest answer to "what would this be scored against"."""
        self._login()
        f = self._finding()

        body = self.client.get(f"/finding/{f.id}").get_data(as_text=True)

        self.assertIn("&ge; 700 or CISA KEV", body)
        self.assertIn("Internet Accessibility (15% weight)", body)

    # -- the statements about statuses -------------------------------------

    def test_risk_acceptance_reopening_is_described_as_conditional(self):
        """`reactivate_expired` is a per-acceptance switch, so an unqualified
        "automatically reopens when expired" is not true of every acceptance."""
        self._login()
        f = self._finding()

        body = self.client.get(f"/finding/{f.id}").get_data(as_text=True)

        self.assertIn("Auto-reactivate findings on expiry", body)
        self.assertNotIn("automatically reopens when expired", body)

    def test_the_no_fix_sweep_names_every_registry_it_actually_checks(self):
        self._login()
        f = self._finding()

        body = self.client.get(f"/finding/{f.id}").get_data(as_text=True)

        self.assertIn("PyPI, npm, Maven, NuGet", body)


class EffectiveScoringPolicyTestCase(unittest.TestCase):
    """The merge itself, without a request in the way."""

    def test_no_engine_yields_the_defaults(self):
        from services.priority_service import (
            DEFAULT_RISK_THRESHOLDS, DEFAULT_WEIGHTS, effective_scoring_policy,
        )
        policy = effective_scoring_policy(None)
        self.assertEqual(policy['thresholds'], DEFAULT_RISK_THRESHOLDS)
        self.assertEqual(policy['weights'], DEFAULT_WEIGHTS)

    def test_a_partial_engine_override_keeps_the_untouched_defaults(self):
        from services.priority_service import (
            DEFAULT_RISK_THRESHOLDS, effective_scoring_policy,
        )

        class _Engine:
            risk_thresholds = {'urgent': 900}
            weights = {'internet_accessible': 30}

        policy = effective_scoring_policy(_Engine())
        self.assertEqual(policy['thresholds']['urgent'], 900)
        self.assertEqual(policy['thresholds']['medium'],
                         DEFAULT_RISK_THRESHOLDS['medium'])
        self.assertEqual(policy['weights']['internet_accessible'], 30)
        self.assertEqual(policy['weights']['severity'], 25)

    def test_garbage_in_an_engine_does_not_take_the_page_down(self):
        """These JSON columns are admin-editable; a bad value must degrade to
        the default rather than raise inside a template render."""
        from services.priority_service import (
            DEFAULT_RISK_THRESHOLDS, effective_scoring_policy,
        )

        class _Engine:
            risk_thresholds = {'urgent': 'not-a-number', 'nonsense': 5}
            weights = None

        policy = effective_scoring_policy(_Engine())
        self.assertEqual(policy['thresholds']['urgent'],
                         DEFAULT_RISK_THRESHOLDS['urgent'])
        self.assertNotIn('nonsense', policy['thresholds'])


if __name__ == '__main__':
    unittest.main()
