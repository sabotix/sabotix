"""
services/migration_service.py::_migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible

Business decision: internet_accessible now weighs far more heavily in the
priority score (2% -> 15%) than before, because for this business's
banking/government client base an internet-facing vulnerability is
categorically more dangerous than the same vulnerability on an
internal-only system. This migration also fixes one NativePrioritizationEngine
row that was saved (before weight-sum validation existed) with weights
summing to 120% instead of 100% — {severity:35, exploitability:25,
criticality:20, data_classification:10, compliance:10, environment:5,
has_auth:5, external_audience:5, internet_accessible:5} — resetting ONLY
that exact broken signature to the new intentional weight distribution, and
retroactively recomputing priority/risk_level for every finding under every
product the fixed engine(s) affect.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

BROKEN_WEIGHTS = {
    'severity': 35, 'exploitability': 25, 'criticality': 20,
    'data_classification': 10, 'compliance': 10, 'environment': 5,
    'has_auth': 5, 'external_audience': 5, 'internet_accessible': 5,
}
NEW_WEIGHTS = {
    'severity': 25, 'exploitability': 20, 'criticality': 12,
    'data_classification': 10, 'compliance': 8, 'environment': 2,
    'has_auth': 5, 'external_audience': 3, 'internet_accessible': 15,
}

from tests import pg_support


class Migration047TestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        # run_migrations already applies 047 as part of normal startup — the
        # engines built by each test below are added AFTER this, so they
        # exist fresh and untouched when each test calls the migration
        # function itself directly.
        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _make_product_with_finding(self, engine, assign_directly=True,
                                    criticality='high', data_classification='confidential',
                                    has_auth=True, external_audience=True, internet_accessible=True,
                                    env_name='prod', severity='Critical'):
        """Builds a product (+ project/env/test/finding) whose raw component
        scores match the hand-verified example from finding #136756:
        severity=100, exploitability=0, criticality=80, data_classification=60,
        compliance=0, environment=100, has_auth=100, external_audience=100,
        internet_accessible=100 (severity now 0-100 like every other factor —
        see priority_service.py's scale-normalization comment)."""
        from models.native import (
            NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
            NativeScanTool, NativeTest, NativeFinding, NativeProjectPrioritizationEngine,
        )
        pt = NativeProduct(name=f"Type-{engine.name}")
        self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(
            name=f"Prod-{engine.name}", prod_type_id=pt.id,
            criticality=criticality, data_classification=data_classification,
            compliance_scope=[], has_auth=has_auth,
            external_audience=external_audience, internet_accessible=internet_accessible,
        )
        self.db.session.add(prod); self.db.session.flush()
        proj = NativeEngagement(name="Proj", product_id=prod.id)
        self.db.session.add(proj); self.db.session.flush()
        # The recompute reads the environment's project id (`product_id`), as every environment has had since the engagement merge.
        self.db.session.add(NativeEnvironment(name=env_name, project_id=proj.id, product_id=prod.id))
        self.db.session.flush()

        if assign_directly:
            self.db.session.add(NativeProjectPrioritizationEngine(product_id=prod.id, engine_id=engine.id))

        tool = self.db.session.query(NativeScanTool).filter_by(name="Test Tool").first()
        if not tool:
            tool = NativeScanTool(name="Test Tool")
            self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=self.db.session.query(NativeEnvironment).filter_by(project_id=proj.id).first().id,
                           scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()

        f = NativeFinding(
            test_id=test.id, title="Internet-facing critical", severity=severity, date=date.today(),
            epss_score=0.0, kev_listed=False, cve=None,
        )
        self.db.session.add(f)
        self.db.session.commit()
        return prod, f

    def test_fixes_engine_with_exact_broken_signature(self):
        from services.migration_service import _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible
        from models.native import NativePrioritizationEngine

        engine = NativePrioritizationEngine(name="Broken Engine", weights=dict(BROKEN_WEIGHTS), is_default=False)
        self.db.session.add(engine); self.db.session.commit()
        engine_id = engine.id

        _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible(self.app)

        self.db.session.expire_all()
        fixed = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual(fixed.weights, NEW_WEIGHTS)

    def test_leaves_different_custom_weight_config_untouched(self):
        """A deliberately-customized engine whose weights sum to something
        other than 100 (or to 100, but with a different distribution than
        the broken signature) must NOT be touched — only the exact broken
        signature is a match."""
        from services.migration_service import _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible
        from models.native import NativePrioritizationEngine

        custom_weights = {
            'severity': 40, 'exploitability': 15, 'criticality': 10,
            'data_classification': 10, 'compliance': 5, 'environment': 5,
            'has_auth': 5, 'external_audience': 5, 'internet_accessible': 5,
        }  # sums to 100, deliberately different distribution than the broken one
        engine = NativePrioritizationEngine(name="Custom Engine", weights=dict(custom_weights), is_default=False)
        self.db.session.add(engine); self.db.session.commit()
        engine_id = engine.id

        _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible(self.app)

        self.db.session.expire_all()
        untouched = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual(untouched.weights, custom_weights)

    def test_leaves_stock_old_default_weights_untouched(self):
        """An engine already using the (valid, sums-to-100) stock OLD
        defaults {30,20,15,10,10,5,5,3,2} is a different signature than the
        broken {35,25,20,...} one and must be left alone — this migration
        targets ONLY the exact broken engine, not a blanket reset-to-new-
        defaults sweep."""
        from services.migration_service import _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible
        from models.native import NativePrioritizationEngine

        old_stock_weights = {
            'severity': 30, 'exploitability': 20, 'criticality': 15,
            'data_classification': 10, 'compliance': 10, 'environment': 5,
            'has_auth': 5, 'external_audience': 3, 'internet_accessible': 2,
        }
        engine = NativePrioritizationEngine(name="Old Stock Engine", weights=dict(old_stock_weights), is_default=False)
        self.db.session.add(engine); self.db.session.commit()
        engine_id = engine.id

        _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible(self.app)

        self.db.session.expire_all()
        untouched = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual(untouched.weights, old_stock_weights)

    def test_recomputes_affected_finding_priority_to_new_total(self):
        """After the fix, a finding under the broken engine's directly
        assigned product gets its priority/risk_level recomputed under the
        NEW weights. Hand-verified (mirrors the finding #136756 walkthrough,
        on the normalized 0-100-per-factor / 0-1000-total scale):
        severity=100, exploitability=0, criticality=80, data_classification=60,
        compliance=0, environment=100, has_auth=100, external_audience=100,
        internet_accessible=100 ->
        (100*25 + 0*20 + 80*12 + 60*10 + 0*8 + 100*2 + 100*5 + 100*3 + 100*15) / 100 * 10
        = (2500+0+960+600+0+200+500+300+1500)/100*10 = 6560/100*10 = 656
        656 >= 450 (needs_action threshold) and < 700 (urgent) -> 'needs_action'."""
        from services.migration_service import _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible
        from models.native import NativePrioritizationEngine

        engine = NativePrioritizationEngine(name="Broken Engine", weights=dict(BROKEN_WEIGHTS), is_default=False)
        self.db.session.add(engine); self.db.session.commit()

        prod, finding = self._make_product_with_finding(engine)
        finding_id = finding.id

        _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible(self.app)

        self.db.session.expire_all()
        from models.native import NativeFinding
        refreshed = self.db.session.get(NativeFinding, finding_id)
        self.assertEqual(refreshed.priority, 656)
        self.assertEqual(refreshed.risk_level, 'needs_action')

    def test_default_engine_broken_signature_affects_unassigned_products_too(self):
        """If the broken engine is the global default, every product with
        no more-specific assignment falls back to it (PriorityService.
        get_engine_for_product), so it must be recomputed too even without a
        direct/product-type mapping row."""
        from services.migration_service import _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible
        from models.native import NativePrioritizationEngine

        # run_migrations() (in setUp) already seeded a legacy "Default"
        # engine (migration 024, old-style user_records/revenue weight
        # keys) with is_default=True. Unset it first — mirroring what
        # routes/config.py always does before saving a new default engine —
        # so get_engine_for_product()'s is_default fallback deterministically
        # resolves to the engine this test actually cares about.
        self.db.session.query(NativePrioritizationEngine).update({NativePrioritizationEngine.is_default: False})
        engine = NativePrioritizationEngine(name="Broken Default Engine", weights=dict(BROKEN_WEIGHTS), is_default=True)
        self.db.session.add(engine); self.db.session.commit()

        prod, finding = self._make_product_with_finding(engine, assign_directly=False)
        finding_id = finding.id

        _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible(self.app)

        self.db.session.expire_all()
        from models.native import NativeFinding
        refreshed = self.db.session.get(NativeFinding, finding_id)
        self.assertEqual(refreshed.priority, 656)
        self.assertEqual(refreshed.risk_level, 'needs_action')

    def test_second_run_is_idempotent_noop(self):
        from services.migration_service import _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible
        from models.native import NativePrioritizationEngine

        engine = NativePrioritizationEngine(name="Broken Engine", weights=dict(BROKEN_WEIGHTS), is_default=False)
        self.db.session.add(engine); self.db.session.commit()
        engine_id = engine.id

        # First run fixes the weights.
        _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible(self.app)
        self.db.session.expire_all()
        once_fixed = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual(once_fixed.weights, NEW_WEIGHTS)

        # Second run: weights no longer match the broken signature, so this
        # is a clean no-op and must not raise or change anything further.
        _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible(self.app)
        self.db.session.expire_all()
        still_fixed = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual(still_fixed.weights, NEW_WEIGHTS)

    def test_noop_when_no_engine_has_broken_signature(self):
        """Fresh/test DB that never had the bug: no engine matches the
        broken signature at all, so the migration must no-op cleanly rather
        than erroring."""
        from services.migration_service import _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible
        # Should simply not raise.
        _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible(self.app)


if __name__ == "__main__":
    unittest.main()
