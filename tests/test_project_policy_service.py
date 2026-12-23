"""Unit tests for ProjectPolicyService (EXC-01).

Validates the complete 14-row decision table, side-effect-free resolution,
name history resolution, environment resolution, and query filter parity.
"""
import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class ProjectPolicyServiceTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db, NativeProduct, NativeProject, NativeEnvironment, NativeProjectNameHistory
        self.db = db
        self.NativeProduct = NativeProduct
        self.NativeProject = NativeProject
        self.NativeEnvironment = NativeEnvironment
        self.NativeProjectNameHistory = NativeProjectNameHistory

        from services.project_policy_service import (
            ProjectPolicyService,
            ProjectExcludedError,
            ProjectExclusionVerdict,
            ResolvedProjectTarget,
        )
        self.service = ProjectPolicyService
        self.ProjectExcludedError = ProjectExcludedError

        # Create baseline entities
        # 1. Excluded portfolio: "Research and Development"
        self.port_excluded = NativeProduct(name="Research and Development")
        # 2. Allowed portfolio: "Core Banking"
        self.port_allowed = NativeProduct(name="Core Banking")
        self.db.session.add_all([self.port_excluded, self.port_allowed])
        self.db.session.flush()

        # 3. Existing excluded project: "proj-excluded-45"
        self.proj_excluded = NativeProject(
            name="proj-excluded-45",
            prod_type_id=self.port_excluded.id,
            dedup_enabled=True,
        )
        # 4. Existing included-override project: "proj-included-override"
        self.proj_included = NativeProject(
            name="proj-included-override",
            prod_type_id=self.port_excluded.id,
            dedup_enabled=True,
        )
        # 5. Existing allowed project: "proj-allowed"
        self.proj_allowed = NativeProject(
            name="proj-allowed",
            prod_type_id=self.port_allowed.id,
            dedup_enabled=True,
        )
        # 6. Existing portfolio-less project: "proj-no-portfolio"
        self.proj_no_port = NativeProject(
            name="proj-no-portfolio",
            prod_type_id=None,
            dedup_enabled=True,
        )
        # 7. Existing renamed project: "proj-renamed-new" (history: "proj-renamed-old")
        self.proj_renamed = NativeProject(
            name="proj-renamed-new",
            prod_type_id=self.port_excluded.id,
            dedup_enabled=True,
        )
        self.db.session.add_all([
            self.proj_excluded,
            self.proj_included,
            self.proj_allowed,
            self.proj_no_port,
            self.proj_renamed,
        ])
        self.db.session.flush()

        self.hist_renamed = NativeProjectNameHistory(
            product_id=self.proj_renamed.id,
            old_name="proj-renamed-old",
            changed_at=datetime.now(timezone.utc),
        )
        self.db.session.add(self.hist_renamed)

        # 8. Environment for proj_excluded
        self.env_excluded = NativeEnvironment(
            product_id=self.proj_excluded.id,
            name="Production",
        )
        self.db.session.add(self.env_excluded)

        self.db.session.commit()

        self.excluded_types = ["Research and Development"]
        self.included_projects = ["proj-included-override"]

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_decision_table_row_1_existing_excluded(self):
        """Row 1: Existing project in excluded portfolio -> EXCLUDED."""
        verdict = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="proj-excluded-45",
            excluded_types=self.excluded_types,
            included_projects=self.included_projects,
        )
        self.assertTrue(verdict.is_excluded)
        self.assertEqual(verdict.reason_code, "portfolio_excluded")
        self.assertEqual(verdict.canonical_project_name, "proj-excluded-45")
        self.assertEqual(verdict.effective_portfolio_name, "Research and Development")
        self.assertTrue(verdict.is_existing)
        self.assertFalse(verdict.resolved_via_history)

    def test_decision_table_row_2_existing_included_override(self):
        """Row 2: Existing project in excluded portfolio but in INCLUDED_PROJECTS -> ACTIVE."""
        verdict = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="proj-included-override",
            excluded_types=self.excluded_types,
            included_projects=self.included_projects,
        )
        self.assertFalse(verdict.is_excluded)
        self.assertEqual(verdict.reason_code, "included_override")
        self.assertTrue(verdict.included_exception_matched)

    def test_decision_table_row_3_existing_allowed_portfolio(self):
        """Row 3: Existing project in allowed portfolio -> ACTIVE."""
        verdict = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="proj-allowed",
            excluded_types=self.excluded_types,
            included_projects=self.included_projects,
        )
        self.assertFalse(verdict.is_excluded)
        self.assertEqual(verdict.reason_code, "not_excluded")

    def test_decision_table_row_4_existing_no_portfolio(self):
        """Row 4: Existing project without portfolio (NULL) -> ACTIVE."""
        verdict = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="proj-no-portfolio",
            excluded_types=self.excluded_types,
            included_projects=self.included_projects,
        )
        self.assertFalse(verdict.is_excluded)
        self.assertEqual(verdict.reason_code, "no_portfolio")

    def test_decision_table_row_5_renamed_project_via_history(self):
        """Row 5: Renamed project resolved via old name history -> EXCLUDED."""
        verdict = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="proj-renamed-old",
            excluded_types=self.excluded_types,
            included_projects=self.included_projects,
        )
        self.assertTrue(verdict.is_excluded)
        self.assertEqual(verdict.reason_code, "portfolio_excluded")
        self.assertTrue(verdict.resolved_via_history)
        self.assertEqual(verdict.canonical_project_name, "proj-renamed-new")
        self.assertEqual(verdict.requested_project_name, "proj-renamed-old")

    def test_decision_table_row_6_renamed_project_canonical_included(self):
        """Row 6: Renamed project with canonical new name in INCLUDED_PROJECTS -> ACTIVE."""
        inc = self.included_projects + ["proj-renamed-new"]
        verdict = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="proj-renamed-old",
            excluded_types=self.excluded_types,
            included_projects=inc,
        )
        self.assertFalse(verdict.is_excluded)
        self.assertEqual(verdict.reason_code, "included_override")
        self.assertTrue(verdict.resolved_via_history)

    def test_decision_table_row_7_renamed_project_old_name_not_bypass(self):
        """Row 7: Renamed project where ONLY old name was listed in INCLUDED_PROJECTS -> EXCLUDED.

        The canonical DB name must be in INCLUDED_PROJECTS; old names do not bypass policy.
        """
        inc = self.included_projects + ["proj-renamed-old"]  # Old name in exceptions
        verdict = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="proj-renamed-old",
            excluded_types=self.excluded_types,
            included_projects=inc,
        )
        self.assertTrue(verdict.is_excluded)
        self.assertEqual(verdict.reason_code, "portfolio_excluded")

    def test_decision_table_row_8_new_project_in_excluded_portfolio(self):
        """Row 8: Candidate new project in excluded portfolio -> EXCLUDED before creation."""
        verdict = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="candidate-new-project",
            product_type_name="Research and Development",
            excluded_types=self.excluded_types,
            included_projects=self.included_projects,
        )
        self.assertTrue(verdict.is_excluded)
        self.assertEqual(verdict.reason_code, "portfolio_excluded")
        self.assertFalse(verdict.is_existing)
        self.assertEqual(verdict.canonical_project_name, "candidate-new-project")
        self.assertEqual(verdict.effective_portfolio_name, "Research and Development")

    def test_decision_table_row_9_new_project_included_override(self):
        """Row 9: Candidate new project in excluded portfolio but in INCLUDED_PROJECTS -> ACTIVE."""
        inc = self.included_projects + ["candidate-exempt-new"]
        verdict = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="candidate-exempt-new",
            product_type_name="Research and Development",
            excluded_types=self.excluded_types,
            included_projects=inc,
        )
        self.assertFalse(verdict.is_excluded)
        self.assertEqual(verdict.reason_code, "included_override")
        self.assertFalse(verdict.is_existing)

    def test_decision_table_row_10_new_project_allowed_portfolio(self):
        """Row 10: Candidate new project with allowed portfolio -> ACTIVE."""
        verdict = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="candidate-banking-service",
            product_type_name="Core Banking",
            excluded_types=self.excluded_types,
            included_projects=self.included_projects,
        )
        self.assertFalse(verdict.is_excluded)
        self.assertEqual(verdict.reason_code, "not_excluded")
        self.assertFalse(verdict.is_existing)

    def test_decision_table_row_11_new_project_no_portfolio(self):
        """Row 11: Candidate new project with no portfolio -> ACTIVE."""
        verdict = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="candidate-standalone",
            product_type_name="",
            excluded_types=self.excluded_types,
            included_projects=self.included_projects,
        )
        self.assertFalse(verdict.is_excluded)
        self.assertEqual(verdict.reason_code, "no_portfolio")
        self.assertFalse(verdict.is_existing)

    def test_decision_table_row_12_existing_project_ignores_request_portfolio(self):
        """Row 12: Request-supplied portfolio cannot bypass existing project's DB portfolio.

        Even if the request specifies 'Core Banking', the existing project's DB portfolio
        ('Research and Development') governs the verdict.
        """
        verdict = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="proj-excluded-45",
            product_type_name="Core Banking",  # Attempted bypass
            excluded_types=self.excluded_types,
            included_projects=self.included_projects,
        )
        self.assertTrue(verdict.is_excluded)
        self.assertEqual(verdict.effective_portfolio_name, "Research and Development")
        self.assertEqual(verdict.requested_portfolio_name, "Core Banking")
        self.assertEqual(verdict.reason_code, "portfolio_excluded")

    def test_decision_table_row_13_empty_excluded_types(self):
        """Row 13: An explicit internal [] override disables exclusion for that call."""
        verdict = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="proj-excluded-45",
            excluded_types=[],
            included_projects=[],
        )
        self.assertFalse(verdict.is_excluded)
        self.assertEqual(verdict.reason_code, "not_excluded")

    def test_decision_table_row_14_blank_persisted_setting_restores_fallback(self):
        """Row 14: a persisted blank uses the environment, then an empty list (no name is a code default, DASH-01)."""
        from unittest.mock import patch
        from models import SystemSetting

        setting = self.db.session.get(SystemSetting, 'EXCLUDED_TYPES')
        if setting is None:
            setting = SystemSetting(key='EXCLUDED_TYPES', value='')
            self.db.session.add(setting)
        else:
            setting.value = ''
        self.db.session.commit()

        with patch.dict(os.environ, {'EXCLUDED_TYPES': ''}):
            excluded, included = self.service.get_exclusion_settings(session=self.db.session)
        self.assertEqual(excluded, [])
        verdict = self.service.evaluate_project(
            self.proj_excluded,
            excluded_types=excluded,
            included_projects=included,
        )
        self.assertFalse(verdict.is_excluded)

        with patch.dict(os.environ, {'EXCLUDED_TYPES': 'Research and Development'}):
            excluded, included = self.service.get_exclusion_settings(session=self.db.session)
        self.assertEqual(excluded, ['Research and Development'])
        verdict = self.service.evaluate_project(
            self.proj_excluded,
            excluded_types=excluded,
            included_projects=included,
        )
        self.assertTrue(verdict.is_excluded)

    def test_side_effect_free_resolution(self):
        """Verifies that resolving and evaluating targets produces zero DB changes/dirty state."""
        # Clean state
        self.assertEqual(len(self.db.session.dirty), 0)
        self.assertEqual(len(self.db.session.new), 0)

        # Evaluate existing and non-existing
        _ = self.service.resolve_and_evaluate(
            session=self.db.session,
            product_name="non-existent-proj",
            product_type_name="Research and Development",
            excluded_types=self.excluded_types,
            included_projects=self.included_projects,
        )
        # Ensure session remains completely untouched
        self.assertEqual(len(self.db.session.dirty), 0)
        self.assertEqual(len(self.db.session.new), 0)
        self.assertIsNone(self.db.session.query(self.NativeProject).filter_by(name="non-existent-proj").first())

    def test_evaluate_environment_id_resolves_via_product_id(self):
        """Evaluates exclusion via environment_id directly traversing NativeEnvironment.product_id."""
        # The excluded portfolio comes from the setting; no name is a code default (DASH-01).
        from models import SystemSetting
        self.db.session.merge(SystemSetting(key='EXCLUDED_TYPES', value='Research and Development'))
        self.db.session.commit()
        verdict = self.service.evaluate_environment_id(
            session=self.db.session,
            environment_id=self.env_excluded.id,
            settings=None,
        )
        self.assertTrue(verdict.is_excluded)
        self.assertEqual(verdict.project_id, self.proj_excluded.id)
        self.assertEqual(verdict.canonical_project_name, "proj-excluded-45")

    def test_assert_scan_intake_allowed_raises_403(self):
        """assert_scan_intake_allowed raises ProjectExcludedError with code and 403 status."""
        with self.assertRaises(self.ProjectExcludedError) as cm:
            self.service.assert_scan_intake_allowed(
                session=self.db.session,
                product_name="proj-excluded-45",
                excluded_types=self.excluded_types,
                included_projects=self.included_projects,
            )
        err = cm.exception
        self.assertEqual(err.http_status, 403)
        self.assertEqual(err.code, "project_excluded")
        err_dict = err.to_dict()
        self.assertFalse(err_dict["success"])
        self.assertEqual(err_dict["code"], "project_excluded")
        self.assertEqual(err_dict["project_name"], "proj-excluded-45")
        self.assertEqual(err_dict["portfolio_name"], "Research and Development")

    def test_active_project_filter_sql_parity(self):
        """Tests that active_project_filter returns identical results to FindingsService."""
        query = (
            self.db.session.query(self.NativeProject)
            .outerjoin(self.NativeProduct, self.NativeProject.prod_type_id == self.NativeProduct.id)
            .filter(self.service.active_project_filter(self.excluded_types, self.included_projects))
            .order_by(self.NativeProject.name)
        )
        active_names = [p.name for p in query.all()]

        # "proj-excluded-45" -> excluded
        # "proj-renamed-new" -> excluded
        # "proj-included-override" -> active (in included_projects)
        # "proj-allowed" -> active (Core Banking)
        # "proj-no-portfolio" -> active (NULL portfolio)
        expected = ["proj-allowed", "proj-included-override", "proj-no-portfolio"]
        self.assertEqual(active_names, expected)
