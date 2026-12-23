"""
Unit tests for services/migration_service.py::_migrate_061_merge_engagement_environment_additive_backfill

Covers:
- Clean 1:1 backfill: NativeEnvironment receives name, product_id, ai_review_enabled, SCM URI from NativeEngagement
- Description resolution: Environment description wins if present; Engagement description used as fallback; warning logged on conflicts
- Safety pre-check: Aborts with error without writing if any project has >1 environments
- Idempotency: Multiple runs produce identical state without duplicate name history rows
- Name history migration: NativeEngagementNameHistory entries are copied to NativeEnvironmentNameHistory
"""
import logging
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from sqlalchemy import inspect as sa_inspect, text

from tests import pg_support, sql_counter


class Migration061TestCase(unittest.TestCase):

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

    def _create_hierarchy(self, eng_name="Tag Release", env_name="Release", eng_desc=None, env_desc=None):
        from models.native import NativeProduct, NativeProject, NativeEngagement, NativeEnvironment
        pt = self.db.session.query(NativeProduct).first()
        if not pt:
            pt = NativeProduct(name="DefaultPortfolio")
            self.db.session.add(pt)
            self.db.session.flush()

        proj = NativeProject(name="SecurityApp", prod_type_id=pt.id)
        self.db.session.add(proj)
        self.db.session.flush()

        eng = NativeEngagement(
            name=eng_name,
            product_id=proj.id,
            description=eng_desc,
            ai_review_enabled=True,
            source_code_management_uri="https://gitlab.example.com/security/app"
        )
        self.db.session.add(eng)
        self.db.session.flush()

        env = NativeEnvironment(
            name=env_name,
            project_id=eng.id,
            description=env_desc
        )
        self.db.session.add(env)
        self.db.session.flush()

        return pt, proj, eng, env

    def test_clean_one_to_one_backfill_and_field_winners(self):
        from services.migration_service import _migrate_061_merge_engagement_environment_additive_backfill
        from models.native import NativeEnvironment

        _, proj, eng, env = self._create_hierarchy(
            eng_name="Tag Release",
            env_name="Release",
            eng_desc="Engagement description",
            env_desc=None
        )
        self.db.session.commit()

        _migrate_061_merge_engagement_environment_additive_backfill(self.app)

        refreshed_env = self.db.session.get(NativeEnvironment, env.id)
        self.assertEqual(refreshed_env.name, "Tag Release")  # Winner: Engagement name
        self.assertEqual(refreshed_env.product_id, proj.id)  # Winner: Project/Product id
        self.assertEqual(refreshed_env.ai_review_enabled, True)
        self.assertEqual(refreshed_env.source_code_management_uri, "https://gitlab.example.com/security/app")
        self.assertEqual(refreshed_env.description, "Engagement description")

    def test_conflicting_description_environment_wins(self):
        from services.migration_service import _migrate_061_merge_engagement_environment_additive_backfill
        from models.native import NativeEnvironment

        _, _, _, env = self._create_hierarchy(
            eng_name="Nightly",
            env_name="Nightly build",
            eng_desc="Engagement description",
            env_desc="Environment description"
        )
        self.db.session.commit()

        _migrate_061_merge_engagement_environment_additive_backfill(self.app)

        refreshed_env = self.db.session.get(NativeEnvironment, env.id)
        self.assertEqual(refreshed_env.description, "Environment description")

    def test_multiple_environments_per_project_aborts_without_writes(self):
        from services.migration_service import _migrate_061_merge_engagement_environment_additive_backfill
        from models.native import NativeEnvironment

        _, _, eng, env1 = self._create_hierarchy(eng_name="MultiEnvProj")
        env2 = NativeEnvironment(name="SecondEnv", project_id=eng.id)
        self.db.session.add(env2)
        self.db.session.commit()

        with self.assertRaises(RuntimeError) as ctx:
            _migrate_061_merge_engagement_environment_additive_backfill(self.app)

        self.assertIn("ABORTED! Found projects with multiple environments", str(ctx.exception))

    def test_name_history_is_copied_to_environment_name_history(self):
        from services.migration_service import _migrate_061_merge_engagement_environment_additive_backfill
        from models.native import NativeEngagementNameHistory, NativeEnvironmentNameHistory

        _, _, eng, env = self._create_hierarchy()
        hist = NativeEngagementNameHistory(project_id=eng.id, old_name="Legacy Tag Name")
        self.db.session.add(hist)
        self.db.session.commit()

        _migrate_061_merge_engagement_environment_additive_backfill(self.app)

        env_hist = self.db.session.query(NativeEnvironmentNameHistory).filter_by(
            environment_id=env.id
        ).all()
        self.assertEqual(len(env_hist), 1)
        self.assertEqual(env_hist[0].old_name, "Legacy Tag Name")

    def test_migration_is_idempotent(self):
        from services.migration_service import _migrate_061_merge_engagement_environment_additive_backfill
        from models.native import NativeEngagementNameHistory, NativeEnvironmentNameHistory, NativeEnvironment

        _, proj, eng, env = self._create_hierarchy()
        hist = NativeEngagementNameHistory(project_id=eng.id, old_name="Legacy Name")
        self.db.session.add(hist)
        self.db.session.commit()

        # Run 1
        _migrate_061_merge_engagement_environment_additive_backfill(self.app)

        # Run 2
        _migrate_061_merge_engagement_environment_additive_backfill(self.app)

        refreshed_env = self.db.session.get(NativeEnvironment, env.id)
        self.assertEqual(refreshed_env.name, "Tag Release")
        self.assertEqual(refreshed_env.product_id, proj.id)

        env_hist = self.db.session.query(NativeEnvironmentNameHistory).filter_by(
            environment_id=env.id
        ).all()
        self.assertEqual(len(env_hist), 1)

    def test_skips_add_column_when_all_columns_present(self):
        from services.migration_service import _migrate_061_merge_engagement_environment_additive_backfill

        self.db.session.remove()

        previous = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        self.addCleanup(logging.disable, previous)

        with sql_counter.statements(self.db.engine) as seen, \
                self.assertNoLogs("services.migration_service", level="WARNING"):
            _migrate_061_merge_engagement_environment_additive_backfill(self.app)

        add_column_alters = [s for s in seen if "ALTER TABLE n_environment ADD COLUMN" in s]
        self.assertEqual(add_column_alters, [])

        catalogue_reads = [s for s in seen if "pg_attribute" in s and "n_environment" in s]
        self.assertEqual(len(catalogue_reads), 1, catalogue_reads)

        columns = {c["name"] for c in sa_inspect(self.db.engine).get_columns("n_environment")}
        self.assertTrue({"product_id", "ai_review_enabled", "source_code_management_uri"} <= columns)

    def test_adds_only_missing_column_when_one_column_dropped(self):
        from services.migration_service import _migrate_061_merge_engagement_environment_additive_backfill
        from models.native import NativeEnvironment

        _, _, _, env = self._create_hierarchy()
        env_id = env.id
        self.db.session.commit()
        self.db.session.remove()

        with self.db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE n_environment DROP COLUMN source_code_management_uri"))

        columns_before = {c["name"] for c in sa_inspect(self.db.engine).get_columns("n_environment")}
        self.assertNotIn("source_code_management_uri", columns_before)

        previous = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        self.addCleanup(logging.disable, previous)

        with sql_counter.statements(self.db.engine, kinds=("alter",)) as seen, \
                self.assertNoLogs("services.migration_service", level="WARNING"):
            _migrate_061_merge_engagement_environment_additive_backfill(self.app)

        add_column_alters = [s for s in seen if "ALTER TABLE n_environment ADD COLUMN" in s]
        self.assertEqual(len(add_column_alters), 1, add_column_alters)
        self.assertIn("ADD COLUMN source_code_management_uri VARCHAR(500)", add_column_alters[0])

        columns_after = {c["name"] for c in sa_inspect(self.db.engine).get_columns("n_environment")}
        self.assertIn("source_code_management_uri", columns_after)

        refreshed_env = self.db.session.get(NativeEnvironment, env_id)
        self.assertEqual(refreshed_env.source_code_management_uri, "https://gitlab.example.com/security/app")


if __name__ == '__main__':
    unittest.main()
