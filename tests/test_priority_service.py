"""
services/priority_service.py — dedicated scoring-formula tests.
Previously had zero direct coverage of compute_priority()/compute_risk_level()
math (only engine-resolution was tested elsewhere) despite this being the
core of the whole Prioritization Engine feature.
"""
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class _F:
    """Minimal finding-like object — compute_priority only reads attributes."""
    def __init__(self, severity='Info', epss_score=None, kev_listed=False, cve=None, cvssv3_score=None):
        self.severity = severity
        self.epss_score = epss_score
        self.kev_listed = kev_listed
        self.cve = cve
        self.cvssv3_score = cvssv3_score


class _P:
    """Minimal product-like object."""
    def __init__(self, id=1, criticality='none', data_classification='internal',
                 compliance_scope=None, has_auth=False, external_audience=False,
                 internet_accessible=False):
        self.id = id
        self.criticality = criticality
        self.data_classification = data_classification
        self.compliance_scope = compliance_scope or []
        self.has_auth = has_auth
        self.external_audience = external_audience
        self.internet_accessible = internet_accessible


class _Engine:
    def __init__(self, weights=None, risk_thresholds=None):
        self.weights = weights
        self.risk_thresholds = risk_thresholds


class PriorityServiceTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- compute_priority --------------------------------------------------

    def test_compute_priority_returns_zero_with_no_engine(self):
        from services.priority_service import compute_priority
        self.assertEqual(compute_priority(_F(), _P(), None), 0)

    def test_compute_priority_floor_all_zero_inputs(self):
        from services.priority_service import compute_priority
        from models.native import NativeProduct, NativeProject, NativeEngagement, NativeEnvironment
        # An explicit 'dev'-tier environment makes _env_score deterministically
        # low (10) instead of the 'unknown' fallback (50) a product with zero
        # environments would get — the fallback is intentionally NOT treated
        # as zero-risk, so it would make a poor floor-value test on its own.
        pt = NativeProduct(name="FloorType"); self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name="FloorProd", prod_type_id=pt.id, criticality='none', data_classification='public')
        self.db.session.add(prod); self.db.session.flush()
        proj = NativeEngagement(name="FloorProj", product_id=prod.id); self.db.session.add(proj); self.db.session.flush()
        self.db.session.add(NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id))  # product_id as migration 061 left it
        self.db.session.commit()

        f = _F(severity='Info', epss_score=0.0, kev_listed=False, cve=None)
        engine = _Engine()  # default weights
        # Every factor is 0 except environment (dev=10, weight=2%): 10*2/100*10 = 2.
        self.assertEqual(compute_priority(f, prod, engine), 2)

    def test_compute_priority_cap_engages_with_extreme_weights(self):
        """min(1000, ...) is a safety ceiling, not something reachable under
        the normal weights-sum-to-100 constraint (every raw factor is 0-100
        and weights sum to 100, so the natural max is already 1000) —
        exercise it directly with a hand-crafted engine that ignores that
        constraint, the way nothing at the route level would ever actually
        produce, to prove the cap itself works."""
        from services.priority_service import compute_priority
        f = _F(severity='Critical', epss_score=1.0, kev_listed=True, cve=None)
        p = _P(criticality='very_high')
        weights = {'severity': 1000, 'exploitability': 0, 'criticality': 0,
                   'data_classification': 0, 'compliance': 0, 'environment': 0,
                   'has_auth': 0, 'external_audience': 0, 'internet_accessible': 0}
        engine = _Engine(weights=weights)
        self.assertEqual(compute_priority(f, p, engine), 1000)

    def test_compute_priority_realistic_max_under_default_weights(self):
        """With weights actually summing to 100 (the only configuration the
        UI allows), the max is now genuinely reachable regardless of weight
        distribution — pin the exact value so a future weight-table change
        is caught."""
        from services.priority_service import compute_priority

        class _Intel:
            epss_score = 1.0
            kev_listed = True

        f = _F(severity='Critical', cve='CVE-2025-0100')
        intel_map = {'CVE-2025-0100': _Intel()}
        p = _P(criticality='very_high', data_classification='secret',
               compliance_scope=['pci', 'hipaa', 'gdpr', 'sox', 'iso27001'],
               has_auth=True, external_audience=True, internet_accessible=True)
        engine = _Engine()  # default weights, sum to 100
        # (100*25 + 100*20 + 100*12 + 100*10 + 100*8 + 50(unknown env fallback)*2
        #   + 100*5 + 100*3 + 100*15) / 100 * 10
        # = (2500+2000+1200+1000+800+100+500+300+1500)/100*10 = 9900/100*10 = 990
        self.assertEqual(compute_priority(f, p, engine, vuln_intel_map=intel_map), 990)

    def test_compute_priority_known_weights_exact_value(self):
        """Hand-computed expected value with non-default weights, to catch
        off-by-100 percentage arithmetic errors."""
        from services.priority_service import compute_priority
        weights = {
            'severity': 50, 'exploitability': 0, 'criticality': 50,
            'data_classification': 0, 'compliance': 0, 'environment': 0,
            'has_auth': 0, 'external_audience': 0, 'internet_accessible': 0,
        }
        engine = _Engine(weights=weights)
        f = _F(severity='High', epss_score=0.0, kev_listed=False, cve=None)  # severity_score=60
        p = _P(criticality='high')  # criticality_score=80
        # raw = (60*50/100 + 80*50/100) * 10 = (30 + 40) * 10 = 700
        self.assertEqual(compute_priority(f, p, engine), 700)

    def test_compute_priority_uses_engine_specific_weights_not_defaults(self):
        from services.priority_service import compute_priority
        # All weight on criticality only.
        weights = {'severity': 0, 'exploitability': 0, 'criticality': 100,
                   'data_classification': 0, 'compliance': 0, 'environment': 0,
                   'has_auth': 0, 'external_audience': 0, 'internet_accessible': 0}
        engine = _Engine(weights=weights)
        f = _F(severity='Critical')  # would dominate under default weights, but not here
        p = _P(criticality='low')  # criticality_score=20
        self.assertEqual(compute_priority(f, p, engine), 200)

    # -- compute_priority_breakdown -------------------------------------------

    def test_priority_breakdown_matches_compute_priority_total(self):
        """The itemized breakdown (shown on the finding detail page) must
        never drift from the actual stored score — same computation, just
        also returning the per-factor contributions."""
        from services.priority_service import compute_priority, compute_priority_breakdown
        weights = {
            'severity': 50, 'exploitability': 0, 'criticality': 50,
            'data_classification': 0, 'compliance': 0, 'environment': 0,
            'has_auth': 0, 'external_audience': 0, 'internet_accessible': 0,
        }
        engine = _Engine(weights=weights)
        f = _F(severity='High', epss_score=0.0, kev_listed=False, cve=None)
        p = _P(criticality='high')

        total = compute_priority(f, p, engine)
        breakdown_total, components = compute_priority_breakdown(f, p, engine)
        self.assertEqual(total, breakdown_total)
        self.assertEqual(total, 700)

        by_key = {c['key']: c for c in components}
        self.assertEqual(by_key['severity']['raw_score'], 60)
        self.assertEqual(by_key['severity']['contribution'], 300)
        self.assertEqual(by_key['criticality']['raw_score'], 80)
        self.assertEqual(by_key['criticality']['contribution'], 400)
        self.assertIn('High', by_key['severity']['label'])
        self.assertIn('High', by_key['criticality']['label'])  # CRITICALITY_LABELS['high']

    def test_priority_breakdown_empty_with_no_engine(self):
        from services.priority_service import compute_priority_breakdown
        total, components = compute_priority_breakdown(_F(), _P(), None)
        self.assertEqual(total, 0)
        self.assertEqual(components, [])

    def test_priority_breakdown_exploit_detail_reflects_epss_and_kev(self):
        from services.priority_service import compute_priority_breakdown

        class _Intel:
            epss_score = 0.42
            kev_listed = True

        engine = _Engine(weights=None)
        f = _F(severity='Info', cve='CVE-2024-1')
        _, components = compute_priority_breakdown(f, _P(), engine,
                                                   vuln_intel_map={'CVE-2024-1': _Intel()})
        exploit = next(c for c in components if c['key'] == 'exploitability')
        self.assertIn('42', exploit['detail'])
        self.assertIn('KEV', exploit['detail'])

    # -- _exploit_score ------------------------------------------------------

    def test_exploit_score_boundaries(self):
        from services.priority_service import _exploit_score
        self.assertEqual(_exploit_score(0.6, False), 60.0)
        self.assertEqual(_exploit_score(0.6, True), 100.0)   # capped, not 110
        self.assertEqual(_exploit_score(0.0, True), 50.0)
        self.assertEqual(_exploit_score(None, None), 0.0)

    # -- _compliance_score -----------------------------------------------

    def test_compliance_score_scales_and_caps(self):
        from services.priority_service import _compliance_score
        self.assertEqual(_compliance_score(_P(compliance_scope=[])), 0)
        self.assertEqual(_compliance_score(_P(compliance_scope=['pci'])), 20)
        self.assertEqual(_compliance_score(_P(compliance_scope=['pci', 'hipaa', 'gdpr', 'sox', 'iso27001'])), 100)
        # 6 valid frameworks would be 120 -> capped at 100
        self.assertEqual(_compliance_score(_P(compliance_scope=['pci', 'hipaa', 'gdpr', 'sox', 'iso27001', 'nist'])), 100)
        # Unknown framework names are ignored, not counted.
        self.assertEqual(_compliance_score(_P(compliance_scope=['not-a-real-framework'])), 0)

    def test_compliance_score_handles_json_string_scope(self):
        """SQLite may deserialize a JSON column as a string in some paths."""
        from services.priority_service import _compliance_score
        self.assertEqual(_compliance_score(_P(compliance_scope='["pci", "hipaa"]')), 40)

    # -- _env_score (previously always fell back to 50 due to a missing import) --

    def test_env_score_detects_production_keyword(self):
        from services.priority_service import _env_score
        from models.native import NativeProduct, NativeProject, NativeEngagement, NativeEnvironment
        pt = NativeProduct(name="T"); self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name="P", prod_type_id=pt.id); self.db.session.add(prod); self.db.session.flush()
        proj = NativeEngagement(name="Proj", product_id=prod.id); self.db.session.add(proj); self.db.session.flush()
        self.db.session.add(NativeEnvironment(name="production", project_id=proj.id, product_id=prod.id))  # as migration 061 left it
        self.db.session.commit()
        self.assertEqual(_env_score(prod), 100)

    def test_env_score_falls_back_to_50_with_no_environments(self):
        from services.priority_service import _env_score
        from models.native import NativeProduct, NativeProject
        pt = NativeProduct(name="T2"); self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name="P2", prod_type_id=pt.id); self.db.session.add(prod); self.db.session.flush()
        self.db.session.commit()
        self.assertEqual(_env_score(prod), 50)

    def test_env_score_falls_back_to_50_on_no_product(self):
        from services.priority_service import _env_score
        self.assertEqual(_env_score(None), 50)

    # -- compute_risk_level --------------------------------------------------

    def test_compute_risk_level_boundaries_and_default_thresholds(self):
        from services.priority_service import compute_risk_level
        engine = _Engine()  # risk_thresholds=None -> defaults {urgent:700, needs_action:450, medium:200}
        self.assertEqual(compute_risk_level(700, engine), 'urgent')
        self.assertEqual(compute_risk_level(699, engine), 'needs_action')
        self.assertEqual(compute_risk_level(450, engine), 'needs_action')
        self.assertEqual(compute_risk_level(449, engine), 'medium')
        self.assertEqual(compute_risk_level(200, engine), 'medium')
        self.assertEqual(compute_risk_level(199, engine), 'low')
        self.assertEqual(compute_risk_level(0, engine), 'low')

    def test_compute_risk_level_none_engine_is_low(self):
        from services.priority_service import compute_risk_level
        self.assertEqual(compute_risk_level(1000, None), 'low')

    def test_compute_risk_level_kev_override_forces_urgent_regardless_of_score(self):
        """A CVE CISA has confirmed is being actively exploited is 'urgent'
        unconditionally -- even with a low numeric score that would
        otherwise land in 'low'."""
        from services.priority_service import compute_risk_level
        engine = _Engine()
        self.assertEqual(compute_risk_level(0, engine, kev_listed=True), 'urgent')
        self.assertEqual(compute_risk_level(50, engine, kev_listed=True), 'urgent')

    def test_compute_risk_level_kev_override_works_even_without_engine(self):
        from services.priority_service import compute_risk_level
        self.assertEqual(compute_risk_level(0, None, kev_listed=True), 'urgent')

    def test_compute_risk_level_not_kev_listed_uses_normal_thresholds(self):
        from services.priority_service import compute_risk_level
        engine = _Engine()
        self.assertEqual(compute_risk_level(0, engine, kev_listed=False), 'low')

    # -- CVSS blending into severity ------------------------------------------

    def test_severity_uses_cvss_when_present(self):
        """CVSS 8.9 must score higher than a same-bucket CVSS 7.0 'High' --
        the categorical table alone can't distinguish them."""
        from services.priority_service import compute_priority_breakdown
        p = _P()
        engine = _Engine()

        f_high_cvss = _F(severity='High', cvssv3_score=8.9)
        f_low_cvss = _F(severity='High', cvssv3_score=7.0)

        total_high, components_high = compute_priority_breakdown(f_high_cvss, p, engine)
        total_low, _ = compute_priority_breakdown(f_low_cvss, p, engine)

        self.assertGreater(total_high, total_low)
        sev_component = next(c for c in components_high if c['key'] == 'severity')
        self.assertAlmostEqual(sev_component['raw_score'], 89.0)

    def test_severity_falls_back_to_categorical_when_no_cvss(self):
        """A finding with no CVSS (e.g. a secrets/SAST finding) must score
        exactly as before -- the categorical table stays the fallback, not a
        removed feature."""
        from services.priority_service import compute_priority_breakdown, SEVERITY_SCORES
        p = _P()
        engine = _Engine()
        f = _F(severity='High', cvssv3_score=None)

        _, components = compute_priority_breakdown(f, p, engine)
        sev_component = next(c for c in components if c['key'] == 'severity')
        self.assertEqual(sev_component['raw_score'], SEVERITY_SCORES['High'])

    # -- _resolve_epss_kev -----------------------------------------------------

    def test_resolve_epss_kev_never_scores_the_first_found_epss(self):
        # FDI-10: the finding's epss_score is the value when first found. With
        # no live row it is not scored; the KEV column still is.
        from services.priority_service import _resolve_epss_kev
        f = _F(epss_score=0.7, kev_listed=True, cve='CVE-2025-0001')
        epss, kev, source = _resolve_epss_kev(f, vuln_intel_map={})
        self.assertEqual(epss, 0.0)
        self.assertTrue(kev)
        self.assertEqual(source, 'finding')

    def test_resolve_epss_kev_falls_back_to_vuln_intel_map(self):
        from services.priority_service import _resolve_epss_kev

        class _Intel:
            epss_score = 0.42
            kev_listed = True

        f = _F(epss_score=None, kev_listed=False, cve='CVE-2025-0002')
        epss, kev, source = _resolve_epss_kev(f, vuln_intel_map={'CVE-2025-0002': _Intel()})
        self.assertEqual(epss, 0.42)
        self.assertTrue(kev)
        self.assertEqual(source, 'vuln_intel')

    def test_resolve_epss_kev_no_cve_no_lookup(self):
        from services.priority_service import _resolve_epss_kev
        f = _F(epss_score=None, kev_listed=False, cve=None)
        epss, kev, source = _resolve_epss_kev(f, vuln_intel_map={})
        self.assertFalse(epss)
        self.assertFalse(kev)
        self.assertEqual(source, 'finding')

    # -- validate_risk_thresholds ---------------------------------------------

    def test_validate_risk_thresholds_accepts_valid_descending_order(self):
        from services.priority_service import validate_risk_thresholds
        self.assertIsNone(validate_risk_thresholds({'urgent': 800, 'needs_action': 500, 'medium': 200}))

    def test_validate_risk_thresholds_rejects_inverted_order(self):
        from services.priority_service import validate_risk_thresholds
        err = validate_risk_thresholds({'urgent': 100, 'needs_action': 500, 'medium': 800})
        self.assertIsNotNone(err)
        self.assertIn("descending", err)

    def test_validate_risk_thresholds_rejects_out_of_range(self):
        from services.priority_service import validate_risk_thresholds
        err = validate_risk_thresholds({'urgent': 2000, 'needs_action': 500, 'medium': 200})
        self.assertIsNotNone(err)

    # -- get_engine_for_product cascade -----------------------------------

    def test_engine_cascade_direct_beats_type_beats_default(self):
        from services.priority_service import PriorityService
        from models.native import (
            NativeProduct, NativeProject, NativePrioritizationEngine,
            NativeProjectPrioritizationEngine, NativeProductPrioritizationEngine,
        )
        pt = NativeProduct(name="CascadeType"); self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name="CascadeProd", prod_type_id=pt.id); self.db.session.add(prod); self.db.session.flush()

        # Migration 024 already seeds a real engine named 'Default' — clear
        # its is_default flag so this test's own default engine is the one
        # actually resolved by the "no mapping at all" cascade step below.
        self.db.session.query(NativePrioritizationEngine).update({NativePrioritizationEngine.is_default: False})

        default_engine = NativePrioritizationEngine(name="CascadeDefault", is_default=True)
        type_engine = NativePrioritizationEngine(name="CascadeTypeEngine")
        direct_engine = NativePrioritizationEngine(name="CascadeDirectEngine")
        self.db.session.add_all([default_engine, type_engine, direct_engine])
        self.db.session.flush()

        svc = PriorityService(session=self.db.session)

        # No mapping at all -> falls back to default.
        self.assertEqual(svc.get_engine_for_product(prod.id).id, default_engine.id)

        # Type-level mapping -> wins over default.
        self.db.session.add(NativeProductPrioritizationEngine(product_type_id=pt.id, engine_id=type_engine.id))
        self.db.session.commit()
        self.assertEqual(svc.get_engine_for_product(prod.id).id, type_engine.id)

        # Direct product mapping -> wins over type.
        self.db.session.add(NativeProjectPrioritizationEngine(product_id=prod.id, engine_id=direct_engine.id))
        self.db.session.commit()
        self.assertEqual(svc.get_engine_for_product(prod.id).id, direct_engine.id)

    # -- NativeVulnIntel live-join enrichment --------------------------------

    def test_compute_priority_uses_vuln_intel_when_finding_has_no_own_data(self):
        from services.priority_service import compute_priority
        from models.native import NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve='CVE-2024-0001', epss_score=0.9, kev_listed=True))
        self.db.session.commit()

        weights = {'severity': 0, 'exploitability': 100, 'criticality': 0,
                   'data_classification': 0, 'compliance': 0, 'environment': 0,
                   'has_auth': 0, 'external_audience': 0, 'internet_accessible': 0}
        engine = _Engine(weights=weights)
        f = _F(severity='Info', epss_score=None, kev_listed=False, cve='CVE-2024-0001')
        # exploit_score should resolve via the live join: 0.9*100=90, +50 for KEV, capped at 100.
        # weight=100 on this factor alone -> 100*100/100*10 = 1000.
        self.assertEqual(compute_priority(f, _P(), engine), 1000)

    def test_compute_priority_gracefully_ignores_missing_vuln_intel(self):
        from services.priority_service import compute_priority
        weights = {'severity': 0, 'exploitability': 100, 'criticality': 0,
                   'data_classification': 0, 'compliance': 0, 'environment': 0,
                   'has_auth': 0, 'external_audience': 0, 'internet_accessible': 0}
        engine = _Engine(weights=weights)
        f = _F(severity='Info', epss_score=None, kev_listed=False, cve='CVE-NOT-IN-TABLE')
        self.assertEqual(compute_priority(f, _P(), engine), 0)

    # -- bulk_lookup_vuln_intel / vuln_intel_map, env_score passthrough ------
    # Regression: compute_priority_breakdown() ran a fresh DB query per
    # finding for both EPSS/KEV lookup and _env_score() — confirmed in
    # production scoring 562 findings for one product took 625ms from this.
    # Bulk callers (project page, recompute-on-change, backfill) now compute
    # both once per product and pass them through; these must produce
    # identical results to the original per-call path.

    def test_bulk_lookup_vuln_intel_returns_dict_keyed_by_cve(self):
        from services.priority_service import bulk_lookup_vuln_intel
        from models.native import NativeVulnIntel
        self.db.session.add_all([
            NativeVulnIntel(cve='CVE-2024-0001', epss_score=0.9, kev_listed=True),
            NativeVulnIntel(cve='CVE-2024-0002', epss_score=0.1, kev_listed=False),
        ])
        self.db.session.commit()

        result = bulk_lookup_vuln_intel(['CVE-2024-0001', 'CVE-2024-0002', 'CVE-NOT-IN-TABLE', None])
        self.assertEqual(set(result.keys()), {'CVE-2024-0001', 'CVE-2024-0002'})
        self.assertEqual(result['CVE-2024-0001'].epss_score, 0.9)

    def test_bulk_lookup_vuln_intel_empty_input_returns_empty_dict_no_query(self):
        from services.priority_service import bulk_lookup_vuln_intel
        self.assertEqual(bulk_lookup_vuln_intel([]), {})
        self.assertEqual(bulk_lookup_vuln_intel([None, '']), {})

    def test_compute_priority_with_prebuilt_vuln_intel_map_matches_live_lookup(self):
        """Passing vuln_intel_map must produce the identical score as the
        default per-call DB lookup — bulk callers can't silently diverge
        from single-finding callers (finding detail page)."""
        from services.priority_service import compute_priority, bulk_lookup_vuln_intel
        from models.native import NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve='CVE-2024-0001', epss_score=0.9, kev_listed=True))
        self.db.session.commit()

        weights = {'severity': 0, 'exploitability': 100, 'criticality': 0,
                   'data_classification': 0, 'compliance': 0, 'environment': 0,
                   'has_auth': 0, 'external_audience': 0, 'internet_accessible': 0}
        engine = _Engine(weights=weights)
        f = _F(severity='Info', epss_score=None, kev_listed=False, cve='CVE-2024-0001')

        live_score = compute_priority(f, _P(), engine)
        vmap = bulk_lookup_vuln_intel([f.cve])
        mapped_score = compute_priority(f, _P(), engine, vuln_intel_map=vmap)
        self.assertEqual(live_score, mapped_score)
        self.assertEqual(mapped_score, 1000)

    def test_compute_priority_with_prebuilt_vuln_intel_map_does_not_query_db(self):
        """When vuln_intel_map is provided, compute_priority_breakdown must
        use it instead of hitting the DB — the whole point of batching."""
        from services.priority_service import compute_priority
        weights = {'severity': 0, 'exploitability': 100, 'criticality': 0,
                   'data_classification': 0, 'compliance': 0, 'environment': 0,
                   'has_auth': 0, 'external_audience': 0, 'internet_accessible': 0}
        engine = _Engine(weights=weights)
        f = _F(severity='Info', epss_score=None, kev_listed=False, cve='CVE-2024-0001')

        with patch('services.priority_service._lookup_vuln_intel') as mock_lookup:
            score = compute_priority(f, _P(), engine, vuln_intel_map={})
            mock_lookup.assert_not_called()
        self.assertEqual(score, 0)  # empty map -> no match -> exploit_score 0

    def test_compute_priority_with_prebuilt_env_score_matches_live_lookup(self):
        from services.priority_service import compute_priority, _env_score
        from models.native import NativeProduct, NativeProject, NativeEngagement, NativeEnvironment
        prod = NativeProject(name="EnvScoreProd")
        self.db.session.add(prod); self.db.session.flush()
        proj = NativeEngagement(name="EnvScoreProj", product_id=prod.id)
        self.db.session.add(proj); self.db.session.flush()
        self.db.session.add(NativeEnvironment(name="production", project_id=proj.id, product_id=prod.id))  # as migration 061 left it
        self.db.session.commit()

        weights = {'severity': 0, 'exploitability': 0, 'criticality': 0,
                   'data_classification': 0, 'compliance': 0, 'environment': 100,
                   'has_auth': 0, 'external_audience': 0, 'internet_accessible': 0}
        engine = _Engine(weights=weights)
        f = _F(severity='Info')

        live_score = compute_priority(f, prod, engine)
        precomputed = _env_score(prod)
        mapped_score = compute_priority(f, prod, engine, env_score=precomputed)
        self.assertEqual(live_score, mapped_score)
        self.assertEqual(mapped_score, 1000)  # 'production' matches the prod/prd/live tier, weight=100 alone

    def test_backfill_all_null_priorities(self):
        from services.priority_service import backfill_all_null_priorities
        from models.native import NativeFinding, NativeProduct, NativeProject, NativeEngagement, NativeEnvironment, NativeTest, NativePrioritizationEngine

        engine = NativePrioritizationEngine(name="DefaultEngineTest", is_default=True)
        self.db.session.add(engine)
        self.db.session.flush()

        pt = NativeProduct(name="T1"); self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name="P1", prod_type_id=pt.id); self.db.session.add(prod); self.db.session.flush()
        proj = NativeEngagement(name="PR1", product_id=prod.id); self.db.session.add(proj); self.db.session.flush()
        # product_id as production has it (0 of 198 environments without product_id, 2026-10-17)
        env = NativeEnvironment(name="env", project_id=proj.id, product_id=prod.id); self.db.session.add(env); self.db.session.flush()
        test = NativeTest(environment_id=env.id); self.db.session.add(test); self.db.session.flush()

        f1 = NativeFinding(test_id=test.id, title="Vuln 1", severity="Critical", priority=None, risk_level=None)
        f2 = NativeFinding(test_id=test.id, title="Vuln 2", severity="High", priority=None, risk_level=None)
        self.db.session.add_all([f1, f2])
        self.db.session.flush()
        f1_id = f1.id
        f2_id = f2.id
        self.db.session.commit()

        count = backfill_all_null_priorities(self.db.session)
        self.assertEqual(count, 2)
        f1_fresh = self.db.session.get(NativeFinding, f1_id)
        f2_fresh = self.db.session.get(NativeFinding, f2_id)
        self.assertIsNotNone(f1_fresh.priority)
        self.assertIsNotNone(f1_fresh.risk_level)
        self.assertIsNotNone(f2_fresh.priority)
        self.assertIsNotNone(f2_fresh.risk_level)


if __name__ == "__main__":
    unittest.main()
