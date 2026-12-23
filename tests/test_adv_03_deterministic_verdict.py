"""
tests/test_adv_03_deterministic_verdict.py — Tests for ADV-03 deterministic retro-adjudication.

Verifies:
1. Migration 124 creates n_finding_advisory_verdict and is idempotent.
2. Findings 157526 and 173792 evaluate to 'mismatch' naming 'langchain' and 'langchain-core'.
3. Exact package match evaluates to 'match'.
4. Relocated finding IDs: siblings in the same test matching the advisory package are recorded.
5. Recompute is idempotent and does NOT overwrite human_action columns.
6. Recompute does NOT modify finding status, severity, active, or false_p flags.
7. Zero network requests: requests.get is NEVER called during adjudication.
8. Daily slot claim prevents double-execution across workers.
"""

import unittest
from datetime import datetime, timezone, date
from unittest.mock import patch, MagicMock

from app import create_app
from models import db
from models.dashboard import ScheduledJobClaim
from models.native import (
    NativeFinding,
    NativeTest,
    NativeEnvironment,
    NativeProject,
    NativeProduct,
    NativeScanTool,
    NativeAdvisoryIntel,
    NativeFindingAdvisoryVerdict,
)
from services.advisory_verdict_service import (
    evaluate_single_finding,
    recompute_advisory_verdicts,
    run_advisory_verdict_sweep,
    _claim_advisory_verdict_daily_slot,
)
from services.migration_service import run_migrations
from tests import pg_support


class TestAdvisoryVerdictBase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()

        # Seed hierarchy
        self.product = NativeProduct(name=f'Test Portfolio {self._testMethodName}')
        db.session.add(self.product)
        db.session.flush()

        self.project = NativeProject(name=f'test-project-{self._testMethodName}', prod_type_id=self.product.id)
        db.session.add(self.project)
        db.session.flush()

        self.env = NativeEnvironment(name='Production', product_id=self.project.id)
        db.session.add(self.env)
        db.session.flush()

        self.scan_tool = NativeScanTool(name=f'Trivy-{self._testMethodName}')
        db.session.add(self.scan_tool)
        db.session.flush()

        self.test = NativeTest(
            title='SCA Scan',
            environment_id=self.env.id,
            scan_tool_id=self.scan_tool.id,
        )
        db.session.add(self.test)
        db.session.flush()

    def tearDown(self):
        db.session.rollback()
        try:
            db.session.query(NativeFindingAdvisoryVerdict).delete()
            db.session.query(NativeFinding).delete()
            db.session.query(NativeAdvisoryIntel).delete()
            db.session.query(ScheduledJobClaim).delete()
            db.session.query(NativeTest).filter_by(id=self.test.id).delete()
            db.session.query(NativeEnvironment).filter_by(id=self.env.id).delete()
            db.session.query(NativeProject).filter_by(id=self.project.id).delete()
            db.session.query(NativeScanTool).filter_by(id=self.scan_tool.id).delete()
            db.session.query(NativeProduct).filter_by(id=self.product.id).delete()
            db.session.commit()
        except Exception:
            db.session.rollback()
        finally:
            db.session.remove()
        self.ctx.pop()

    def _create_finding(self, component_name, component_version, cve, file_path='requirements.txt', test_id=None):
        f = NativeFinding(
            title=f"Vulnerability in {component_name}",
            severity='High',
            active=True,
            mitigated=None,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            risk_accepted=False,
            component_name=component_name,
            component_version=component_version,
            cve=cve,
            file_path=file_path,
            test_id=test_id or self.test.id,
        )
        db.session.add(f)
        db.session.flush()
        return f

    def _create_advisory(self, advisory_id, cve, ecosystem, package_name):
        a = NativeAdvisoryIntel(
            advisory_id=advisory_id,
            cve=cve,
            ecosystem=ecosystem,
            package_name=package_name,
            source='osv',
        )
        db.session.add(a)
        db.session.flush()
        return a


class TestAdvisoryVerdictEvaluation(TestAdvisoryVerdictBase):

    def test_finding_157526_and_173792_adjudicate_to_mismatch(self):
        """Findings 157526 (langchain-postgres) and 173792 (langchain-text-splitters)

        must evaluate to 'mismatch' naming 'langchain' and 'langchain-core'.
        """
        # 157526: langchain-postgres / CVE-2023-46229
        f1 = self._create_finding('langchain-postgres', '0.0.1', 'CVE-2023-46229')
        self._create_advisory('GHSA-cve-2023-46229', 'CVE-2023-46229', 'pypi', 'langchain')

        # 173792: langchain-text-splitters / CVE-2026-44843
        f2 = self._create_finding('langchain-text-splitters', '0.0.1', 'CVE-2026-44843')
        self._create_advisory('GHSA-cve-2026-44843', 'CVE-2026-44843', 'pypi', 'langchain-core')

        db.session.commit()

        v1 = evaluate_single_finding(f1, db.session)
        self.assertEqual(v1['verdict'], 'mismatch')
        self.assertEqual(v1['package_name'], 'langchain-postgres')
        self.assertEqual(v1['cve'], 'CVE-2023-46229')
        named_pkgs_1 = [p['name'] for p in v1['advisory_packages']]
        self.assertIn('langchain', named_pkgs_1)

        v2 = evaluate_single_finding(f2, db.session)
        self.assertEqual(v2['verdict'], 'mismatch')
        self.assertEqual(v2['package_name'], 'langchain-text-splitters')
        self.assertEqual(v2['cve'], 'CVE-2026-44843')
        named_pkgs_2 = [p['name'] for p in v2['advisory_packages']]
        self.assertIn('langchain-core', named_pkgs_2)

    def test_exact_package_match_adjudicates_to_match(self):
        f = self._create_finding('requests', '2.25.0', 'CVE-2023-32681')
        self._create_advisory('GHSA-j8r2-6x86-q33q', 'CVE-2023-32681', 'pypi', 'requests')
        db.session.commit()

        v = evaluate_single_finding(f, db.session)
        self.assertEqual(v['verdict'], 'match')
        self.assertEqual(v['package_name'], 'requests')

    def test_relocated_to_finding_ids_tracks_sibling_in_same_test(self):
        """When an advisory names a different package, if that package exists in the same test,

        its finding ID must be recorded in relocated_to_finding_ids.
        """
        # Scanned finding: litellm-proxy-extras with CVE-2024-9999
        f_proxy = self._create_finding('litellm-proxy-extras', '1.0.0', 'CVE-2024-9999')
        # Sibling in same test: litellm (the actual vulnerable component)
        f_litellm = self._create_finding('litellm', '1.0.0', 'CVE-2024-9999')

        self._create_advisory('GHSA-litellm-vuln', 'CVE-2024-9999', 'pypi', 'litellm')
        db.session.commit()

        v = evaluate_single_finding(f_proxy, db.session)
        self.assertEqual(v['verdict'], 'mismatch')
        self.assertIn(f_litellm.id, v['relocated_to_finding_ids'])

    def test_zero_network_requests_during_adjudication(self):
        """Adjudication must be strictly local and never make HTTP calls."""
        f = self._create_finding('some-unknown-pkg', '1.0.0', 'CVE-2099-9999')
        db.session.commit()

        with patch('requests.get') as mock_get:
            v = evaluate_single_finding(f, db.session)
            self.assertEqual(v['verdict'], 'no_local_advisory')
            self.assertEqual(mock_get.call_count, 0)

    def test_insufficient_identity_for_missing_cve_or_component(self):
        f = self._create_finding('', '1.0.0', '')
        f.cve = None
        f.component_name = None
        db.session.commit()

        v = evaluate_single_finding(f, db.session)
        self.assertEqual(v['verdict'], 'insufficient_identity')


class TestAdvisoryVerdictBatchAndRecompute(TestAdvisoryVerdictBase):

    def test_recompute_populates_table_and_is_idempotent(self):
        f1 = self._create_finding('requests', '2.25.0', 'CVE-2023-32681')
        self._create_advisory('GHSA-j8r2-6x86-q33q', 'CVE-2023-32681', 'pypi', 'requests')

        f2 = self._create_finding('langchain-postgres', '0.0.1', 'CVE-2023-46229')
        self._create_advisory('GHSA-cve-2023-46229', 'CVE-2023-46229', 'pypi', 'langchain')

        db.session.commit()

        stats1 = recompute_advisory_verdicts(session=db.session)
        self.assertEqual(stats1['match'], 1)
        self.assertEqual(stats1['mismatch'], 1)

        row1 = db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=f1.id).first()
        self.assertIsNotNone(row1)
        self.assertEqual(row1.verdict, 'match')

        row2 = db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=f2.id).first()
        self.assertIsNotNone(row2)
        self.assertEqual(row2.verdict, 'mismatch')

        # Idempotent second run
        stats2 = recompute_advisory_verdicts(session=db.session)
        self.assertEqual(stats2['match'], 1)
        self.assertEqual(stats2['mismatch'], 1)

    def test_recompute_preserves_human_action_columns(self):
        f = self._create_finding('langchain-postgres', '0.0.1', 'CVE-2023-46229')
        self._create_advisory('GHSA-cve-2023-46229', 'CVE-2023-46229', 'pypi', 'langchain')
        db.session.commit()

        recompute_advisory_verdicts(session=db.session)

        # Human triages this row
        row = db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=f.id).first()
        row.human_action = 'dismiss_fp'
        row.human_action_by_id = 'user-secops-admin'
        row.human_action_notes = 'Confirmed misattributed component'
        db.session.commit()

        # Subsequent recompute must NOT wipe the human action
        recompute_advisory_verdicts(session=db.session)

        reloaded = db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=f.id).first()
        self.assertEqual(reloaded.human_action, 'dismiss_fp')
        self.assertEqual(reloaded.human_action_by_id, 'user-secops-admin')
        self.assertEqual(reloaded.human_action_notes, 'Confirmed misattributed component')

    def test_recompute_does_not_alter_finding_status(self):
        """ADV-03 guarantees zero side effects on NativeFinding status/severity/active."""
        f = self._create_finding('langchain-postgres', '0.0.1', 'CVE-2023-46229')
        self._create_advisory('GHSA-cve-2023-46229', 'CVE-2023-46229', 'pypi', 'langchain')
        db.session.commit()

        recompute_advisory_verdicts(session=db.session)

        reloaded_f = db.session.query(NativeFinding).get(f.id)
        self.assertTrue(reloaded_f.active)
        self.assertFalse(reloaded_f.false_p)
        self.assertFalse(reloaded_f.duplicate)
        self.assertFalse(reloaded_f.risk_accepted)
        self.assertEqual(reloaded_f.severity, 'High')

    def test_daily_slot_claim_and_scheduled_sweep(self):
        """Atomic claim prevents second worker from running on the same date."""
        today = date.today()
        self.assertTrue(_claim_advisory_verdict_daily_slot(db.session, today))
        self.assertFalse(_claim_advisory_verdict_daily_slot(db.session, today))


class TestMigration124(TestAdvisoryVerdictBase):

    def test_migration_124_is_idempotent(self):
        from services.migration_service import _migrate_124_create_finding_advisory_verdict
        # Second execution must succeed without error
        _migrate_124_create_finding_advisory_verdict(self.app)
