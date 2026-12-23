"""
services/migration_service.py::_migrate_049_normalize_priority_scale_and_fix_legacy_engines

Confirmed live: this deployment's actual is_default=True engine ("Default",
id=1, seeded by migration 024) had legacy weights {'severity': 35,
'exploitability': 25, 'criticality': 20, 'user_records': 5, 'revenue': 5,
'external_audience': 5, 'internet_accessible': 5} -- missing
data_classification/compliance/environment/has_auth entirely (silently
inherited from DEFAULT_WEIGHTS at score time) and, critically, its own
stale internet_accessible: 5 permanently shadowed the business-priority
re-weight to 15 for every product falling back to it (i.e. most products).

Separately, the scoring scale itself was broken: severity ran 0-1000 while
every other factor ran 0-100, so the real achievable ceiling was
9*severity_weight+100 (~325-415 under this deployment's actual configs),
while risk_thresholds were calibrated against a fictional 0-1150 ceiling --
'needs_action' (500) needed severity weight >=44%, 'urgent' (800) needed
>=78%, both unreachable under any weight set that gives real weight to the
other 8 factors. This migration normalizes severity to 0-100 (see
priority_service.py), rescales the total to a genuinely-reachable 0-1000,
resets thresholds still at the old broken default, and fixes any engine
with an incomplete/legacy weights dict.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

LEGACY_WEIGHTS = {
    'severity': 35, 'exploitability': 25, 'criticality': 20,
    'user_records': 5, 'revenue': 5, 'external_audience': 5, 'internet_accessible': 5,
}
NEW_WEIGHTS = {
    'severity': 25, 'exploitability': 20, 'criticality': 12,
    'data_classification': 10, 'compliance': 8, 'environment': 2,
    'has_auth': 5, 'external_audience': 3, 'internet_accessible': 15,
}
OLD_DEFAULT_THRESHOLDS = {'urgent': 800, 'needs_action': 500, 'medium': 200}
NEW_DEFAULT_THRESHOLDS = {'urgent': 700, 'needs_action': 450, 'medium': 200}

from tests import pg_support


class Migration049TestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        # run_migrations already applies 049 as part of normal startup (and
        # seeds its own legacy "Default" engine via 024) -- engines built by
        # each test below are added AFTER this, so they're fresh and
        # untouched when a test calls the migration function directly.
        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _migrate(self):
        from services.migration_service import _migrate_049_normalize_priority_scale_and_fix_legacy_engines
        _migrate_049_normalize_priority_scale_and_fix_legacy_engines(self.app)

    def _make_product_with_finding(self, engine, severity='Critical', **product_kwargs):
        from models.native import (
            NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
            NativeScanTool, NativeTest, NativeFinding, NativeProjectPrioritizationEngine,
        )
        defaults = dict(criticality='high', data_classification='confidential',
                         compliance_scope=[], has_auth=True, external_audience=True,
                         internet_accessible=True)
        defaults.update(product_kwargs)
        pt = NativeProduct(name=f"Type-{engine.name}-{severity}")
        self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name=f"Prod-{engine.name}-{severity}", prod_type_id=pt.id, **defaults)
        self.db.session.add(prod); self.db.session.flush()
        proj = NativeEngagement(name="Proj", product_id=prod.id)
        self.db.session.add(proj); self.db.session.flush()
        # The recompute reads the environment's project id (`product_id`), as every environment has had since the engagement merge.
        self.db.session.add(NativeEnvironment(name="prod", project_id=proj.id, product_id=prod.id))
        self.db.session.flush()
        self.db.session.add(NativeProjectPrioritizationEngine(product_id=prod.id, engine_id=engine.id))

        tool = self.db.session.query(NativeScanTool).filter_by(name="Test Tool").first()
        if not tool:
            tool = NativeScanTool(name="Test Tool")
            self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=self.db.session.query(NativeEnvironment).filter_by(project_id=proj.id).first().id,
                           scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()

        f = NativeFinding(test_id=test.id, title="Test finding", severity=severity, date=date.today(),
                           epss_score=0.0, kev_listed=False, cve=None)
        self.db.session.add(f)
        self.db.session.commit()
        return prod, f

    # -- weights fix ---------------------------------------------------------

    def test_fixes_legacy_engine_missing_canonical_keys(self):
        from models.native import NativePrioritizationEngine
        engine = NativePrioritizationEngine(name="Legacy Default", weights=dict(LEGACY_WEIGHTS), is_default=True)
        self.db.session.add(engine); self.db.session.commit()
        engine_id = engine.id

        self._migrate()

        self.db.session.expire_all()
        fixed = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual(fixed.weights, NEW_WEIGHTS)

    def test_leaves_complete_weights_dict_untouched(self):
        """An engine whose weights already cover all 9 canonical keys (even
        if the values themselves are unusual/custom) is not a legacy dict
        and must not be silently overwritten."""
        from models.native import NativePrioritizationEngine
        custom = {
            'severity': 40, 'exploitability': 15, 'criticality': 10,
            'data_classification': 10, 'compliance': 5, 'environment': 5,
            'has_auth': 5, 'external_audience': 5, 'internet_accessible': 5,
        }
        engine = NativePrioritizationEngine(name="Complete Custom", weights=dict(custom), is_default=False)
        self.db.session.add(engine); self.db.session.commit()
        engine_id = engine.id

        self._migrate()

        self.db.session.expire_all()
        untouched = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual(untouched.weights, custom)

    # -- thresholds reset ------------------------------------------------

    def test_resets_null_thresholds_to_new_default(self):
        from models.native import NativePrioritizationEngine
        engine = NativePrioritizationEngine(name="No Thresholds", weights=dict(NEW_WEIGHTS), is_default=False, risk_thresholds=None)
        self.db.session.add(engine); self.db.session.commit()
        engine_id = engine.id

        self._migrate()

        self.db.session.expire_all()
        fixed = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual(fixed.risk_thresholds, NEW_DEFAULT_THRESHOLDS)

    def test_resets_old_default_thresholds_to_new_default(self):
        from models.native import NativePrioritizationEngine
        engine = NativePrioritizationEngine(name="Old Default Thresholds", weights=dict(NEW_WEIGHTS),
                                             is_default=False, risk_thresholds=dict(OLD_DEFAULT_THRESHOLDS))
        self.db.session.add(engine); self.db.session.commit()
        engine_id = engine.id

        self._migrate()

        self.db.session.expire_all()
        fixed = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual(fixed.risk_thresholds, NEW_DEFAULT_THRESHOLDS)

    def test_leaves_genuinely_custom_thresholds_untouched(self):
        """An admin-set threshold that isn't the old broken default can't be
        safely auto-migrated (we don't know what they intended) -- left
        alone, just logged for manual review."""
        from models.native import NativePrioritizationEngine
        custom_thresholds = {'urgent': 900, 'needs_action': 600, 'medium': 300}
        engine = NativePrioritizationEngine(name="Custom Thresholds", weights=dict(NEW_WEIGHTS),
                                             is_default=False, risk_thresholds=dict(custom_thresholds))
        self.db.session.add(engine); self.db.session.commit()
        engine_id = engine.id

        self._migrate()

        self.db.session.expire_all()
        untouched = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual(untouched.risk_thresholds, custom_thresholds)

    # -- full retroactive recompute --------------------------------------

    def test_recomputes_finding_priority_under_new_scale(self):
        """Hand-verified: severity=100 (Critical), exploitability=0,
        criticality=80 (high), data_classification=60 (confidential),
        compliance=0, environment=100 (prod), has_auth=100,
        external_audience=100, internet_accessible=100, under NEW_WEIGHTS ->
        (100*25+0*20+80*12+60*10+0*8+100*2+100*5+100*3+100*15)/100*10
        = (2500+0+960+600+0+200+500+300+1500)/100*10 = 6560/100*10 = 656."""
        from models.native import NativePrioritizationEngine, NativeFinding
        engine = NativePrioritizationEngine(name="Legacy Default 2", weights=dict(LEGACY_WEIGHTS), is_default=False)
        self.db.session.add(engine); self.db.session.commit()

        prod, f = self._make_product_with_finding(engine)
        finding_id = f.id

        self._migrate()

        self.db.session.expire_all()
        refreshed = self.db.session.get(NativeFinding, finding_id)
        self.assertEqual(refreshed.priority, 656)
        self.assertEqual(refreshed.risk_level, 'needs_action')

    def test_recomputes_findings_across_multiple_unrelated_products(self):
        """Unlike migration 047 (scoped to one broken engine's products),
        049 changes the scoring SCALE itself -- every product's findings are
        stale regardless of which engine produced them."""
        from models.native import NativePrioritizationEngine, NativeFinding
        engine_a = NativePrioritizationEngine(name="Engine A", weights=dict(NEW_WEIGHTS), is_default=False)
        engine_b = NativePrioritizationEngine(name="Engine B", weights=dict(NEW_WEIGHTS), is_default=False)
        self.db.session.add_all([engine_a, engine_b]); self.db.session.commit()

        _, f_a = self._make_product_with_finding(engine_a, severity='High')
        _, f_b = self._make_product_with_finding(engine_b, severity='Low')
        fa_id, fb_id = f_a.id, f_b.id

        self._migrate()

        self.db.session.expire_all()
        refreshed_a = self.db.session.get(NativeFinding, fa_id)
        refreshed_b = self.db.session.get(NativeFinding, fb_id)
        self.assertIsNotNone(refreshed_a.priority)
        self.assertIsNotNone(refreshed_b.priority)

    def test_idempotent_second_run_does_not_error(self):
        from models.native import NativePrioritizationEngine
        engine = NativePrioritizationEngine(name="Legacy Default 3", weights=dict(LEGACY_WEIGHTS), is_default=False)
        self.db.session.add(engine); self.db.session.commit()
        engine_id = engine.id

        self._migrate()
        self._migrate()  # must not raise

        self.db.session.expire_all()
        fixed = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual(fixed.weights, NEW_WEIGHTS)
        self.assertEqual(fixed.risk_thresholds, NEW_DEFAULT_THRESHOLDS)


if __name__ == "__main__":
    unittest.main()
