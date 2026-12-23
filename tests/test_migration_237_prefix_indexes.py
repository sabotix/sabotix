"""Migration 237 (latency report): an index whose columns are the leading columns of another index goes.

Pins: after migrating, none of the twenty-one listed indexes exists and every index that stands in for them does
(the fresh-database path: `create_all` makes the model's indexes, the old migrations recreate some `idx_*` names, 237
drops them); the models declare no dropped name and do declare the stand-ins that are not constraints; the list holds
nothing migration 236 drops or keeps; a re-run issues no DROP; a dropped index that comes back is dropped again, one
DROP each; a missing, INVALID, partial or differently-ordered covering index keeps the drop from happening; an index
that backs a constraint, is unique or is partial is never dropped; an INVALID dropped-side index is still dropped; the second covering index is used when the first is
gone; 237 is recorded once, right after 236.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from sqlalchemy import text

from tests import pg_support
from tests import sql_counter

MIGRATION = "237_drop_prefix_redundant_indexes"
LOGGER = "services.migration_service"

#: Each dropped index: its table and its columns, for putting one back after a test dropped or replaced it.
COLUMNS = {
    "ix_n_advisory_intel_advisory_id": ("n_advisory_intel", "advisory_id"),
    "ix_n_advisory_intel_cve": ("n_advisory_intel", "cve"),
    "ix_scheduled_job_run_job_name": ("scheduled_job_run", "job_name"),
    "idx_finding_obs_import": ("n_finding_observation", "test_import_id"),
    "ix_ai_review_job_finding_id": ("ai_review_job", "finding_id"),
    "idx_ai_review_job_finding": ("ai_review_job", "finding_id"),
    "idx_ra_revision_ra_id": ("n_risk_acceptance_revision", "risk_acceptance_id"),
    "ix_n_risk_acceptance_revision_risk_acceptance_id": ("n_risk_acceptance_revision", "risk_acceptance_id"),
    "ix_api_token_scope_api_token_id": ("api_token_scope", "api_token_id"),
    "ix_n_taxonomy_standard": ("n_taxonomy", "standard"),
    "ix_n_environment_product_id": ("n_environment", "product_id"),
    "ix_manual_scan_task_job_id": ("manual_scan_task", "job_id"),
    "ix_manual_scan_job_status": ("manual_scan_job", "status"),
    "ix_manual_scan_job_environment_id": ("manual_scan_job", "environment_id"),
    "ix_manual_scan_report_task_id": ("manual_scan_report", "task_id"),
    "idx_manual_scan_log_archive_job_attempt": ("manual_scan_log_archive", "job_id, attempt"),
    "ix_manual_scan_log_archive_job_id": ("manual_scan_log_archive", "job_id"),
    "ix_n_dast_route_product_id": ("n_dast_route", "product_id"),
    "ix_n_dast_route_source_product_id": ("n_dast_route_source", "product_id"),
    "ix_n_dast_route_suggestion_dismissal_product_id": ("n_dast_route_suggestion_dismissal", "product_id"),
    "ix_n_parser_definition_revision_definition_id": ("n_parser_definition_revision", "definition_id"),
}


class Migration237PrefixIndexesTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()  # runs the migrations, 237 included
        cls.app.config["TESTING"] = True

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.db = db
        self.addCleanup(self.db.session.remove)
        self.addCleanup(self._restore)

    def _restore(self):
        """Leave the schema as the migration made it, whatever a test did. A test that changes a covering index puts
        it back with its own cleanup, which runs before this one (cleanups run last-registered first)."""
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            conn.execute(text("DELETE FROM scheduled_job_run WHERE job_name = 'mig237'"))
            conn.execute(text("ALTER TABLE n_taxonomy DROP CONSTRAINT IF EXISTS ix_n_taxonomy_standard"))
            for name in COLUMNS:
                conn.execute(text(f"DROP INDEX IF EXISTS {name}"))

    # -- helpers ---------------------------------------------------------------------------------------------------

    def _row(self, name):
        self.db.session.rollback()
        return self.db.session.execute(text(
            "SELECT c.relname, i.indisvalid, i.indisunique, pg_get_indexdef(i.indexrelid) FROM pg_index i "
            "JOIN pg_class c ON c.oid = i.indrelid WHERE i.indexrelid = to_regclass(:name)"),
            {"name": name}).first()

    def _ddl(self, statement):
        self.db.session.rollback()
        self.db.session.execute(text(statement))
        self.db.session.commit()

    def _run(self):
        from services.migration_service import _migrate_237_drop_prefix_redundant_indexes
        self.db.session.rollback()  # no transaction of ours may sit between a CONCURRENTLY statement and its wait
        _migrate_237_drop_prefix_redundant_indexes(self.app)

    def _recreate(self, name):
        table, columns = COLUMNS[name]
        self._ddl(f"CREATE INDEX {name} ON {table} ({columns})")

    def _restore_job_started(self):
        self._ddl("DROP INDEX IF EXISTS ix_scheduled_job_run_job_started")
        self._ddl("CREATE INDEX ix_scheduled_job_run_job_started ON scheduled_job_run (job_name, started_at DESC)")

    def _restore_advisory_cover(self):
        self._ddl("DROP INDEX IF EXISTS ix_advisory_cve_eco_pkg")
        self._ddl("CREATE INDEX ix_advisory_cve_eco_pkg ON n_advisory_intel (cve, ecosystem, package_name)")

    # -- the end state ---------------------------------------------------------------------------------------------

    def test_the_list_is_the_one_columns_map_describes(self):
        from services.migration_service import M237_PREFIX_INDEXES
        self.assertEqual(len(M237_PREFIX_INDEXES), 21)
        self.assertEqual({name for name, _c, _t in M237_PREFIX_INDEXES}, set(COLUMNS))
        for name, _coverers, table in M237_PREFIX_INDEXES:
            self.assertEqual(COLUMNS[name][0], table, name)

    def test_the_list_holds_nothing_236_drops_or_keeps(self):
        from services.migration_service import M236_DUPLICATE_INDEXES, M236_SUPERSEDED_INDEX, M237_PREFIX_INDEXES
        names = {name for name, _c, _t in M237_PREFIX_INDEXES}
        covering = {c for _n, coverers, _t in M237_PREFIX_INDEXES for c in coverers}
        decided_by_236 = {d for d, _k, _t in M236_DUPLICATE_INDEXES} | {k for _d, k, _t in M236_DUPLICATE_INDEXES}
        decided_by_236 |= {M236_SUPERSEDED_INDEX[0], M236_SUPERSEDED_INDEX[1]}
        self.assertEqual(names & decided_by_236, set())
        self.assertEqual(covering & names, set(), "a stand-in must never be dropped by the same migration")

    def test_the_dropped_indexes_are_gone_and_every_stand_in_is_valid(self):
        from services.migration_service import M237_PREFIX_INDEXES
        for name, coverers, table in M237_PREFIX_INDEXES:
            self.assertIsNone(self._row(name), name)
            self.assertTrue(any((self._row(c) or (None, False))[:2] == (table, True) for c in coverers), name)

    def test_the_models_declare_no_dropped_index_and_declare_the_plain_stand_ins(self):
        from models import db
        from services.migration_service import M237_PREFIX_INDEXES
        for name, coverers, table in M237_PREFIX_INDEXES:
            declared = {str(i.name) for i in db.metadata.tables[table].indexes}
            self.assertNotIn(name, declared, f"{table}: the model must not declare {name}")
            constraints = {str(c.name) for c in db.metadata.tables[table].constraints}
            for cover in coverers:
                self.assertTrue(cover in declared or cover in constraints,
                                f"{table}: the model must declare {cover}, which stands in for {name}")

    def test_the_job_run_stand_in_is_what_the_model_declares(self):
        row = self._row("ix_scheduled_job_run_job_started")
        self.assertEqual(row[:2], ("scheduled_job_run", True))
        self.assertIn("(job_name, started_at DESC)", row[3])

    def test_it_is_recorded_once_and_right_after_236(self):
        from services.migration_service import _migration_list
        names = [name for name, _ in _migration_list()]
        self.assertEqual(names.index(MIGRATION), names.index("236_drop_duplicate_indexes") + 1)
        self.assertEqual(sum(1 for n in names if n.startswith("237_")), 1)
        self.db.session.rollback()
        self.assertEqual(self.db.session.execute(text("SELECT count(*) FROM migration_history WHERE name = :n"),
                                                 {"n": MIGRATION}).scalar(), 1)

    # -- re-runs ---------------------------------------------------------------------------------------------------

    def test_a_rerun_issues_no_drop_and_changes_nothing(self):
        from services.migration_service import M237_PREFIX_INDEXES, run_migrations
        covering = sorted({c for _n, coverers, _t in M237_PREFIX_INDEXES for c in coverers})
        before = [self._row(n) for n in covering]
        with sql_counter.statements(self.db.engine) as seen:
            self._run()
            self._run()
        self.assertFalse([s for s in seen if "DROP INDEX" in s.upper() or "CREATE INDEX" in s.upper()], seen)
        run_migrations(self.app)  # through the runner, which skips it as applied
        self.assertEqual([self._row(n) for n in covering], before)

    def test_a_rerun_logs_each_index_as_already_gone(self):
        with self.assertLogs(LOGGER, level="INFO") as logs:
            self._run()
        gone = [m for m in logs.output if "237:" in m and "is already gone" in m]
        self.assertEqual(len(gone), len(COLUMNS), gone)

    def test_indexes_that_come_back_are_dropped_again_with_one_drop_each(self):
        for name in COLUMNS:
            self._recreate(name)
            self.assertIsNotNone(self._row(name), name)
        with sql_counter.statements(self.db.engine) as seen:
            with self.assertLogs(LOGGER, level="INFO") as logs:
                self._run()
        drops = [s for s in seen if "DROP INDEX" in s.upper()]
        self.assertEqual(len(drops), len(COLUMNS), drops)
        for name in COLUMNS:
            self.assertIsNone(self._row(name), name)
            self.assertEqual(sum(1 for s in drops if f" {name}" in s), 1, name)
            self.assertTrue(any(f"dropped {name} (covered by" in m for m in logs.output), name)
        from services.migration_service import M237_PREFIX_INDEXES
        for _n, coverers, table in M237_PREFIX_INDEXES:
            self.assertTrue(any((self._row(c) or (None, False))[:2] == (table, True) for c in coverers))

    # -- what the covering index has to be -------------------------------------------------------------------------

    def test_a_missing_covering_index_keeps_the_index(self):
        self.addCleanup(self._restore_advisory_cover)
        self._ddl("DROP INDEX ix_advisory_cve_eco_pkg")
        self._recreate("ix_n_advisory_intel_cve")
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertIsNotNone(self._row("ix_n_advisory_intel_cve"))
        self.assertTrue(any("ix_n_advisory_intel_cve stays: the covering index does not exist" in m
                            for m in logs.output), logs.output)

    def test_an_invalid_covering_index_keeps_the_index(self):
        self.addCleanup(self._restore_job_started)
        self._ddl("DROP INDEX ix_scheduled_job_run_job_started")
        self._ddl("INSERT INTO scheduled_job_run (job_name, started_at, status) "
                  "VALUES ('mig237', '2026-01-01', 'success'), ('mig237', '2026-01-01', 'success')")
        with self.db.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            with self.assertRaises(Exception):
                conn.execute(text("CREATE UNIQUE INDEX CONCURRENTLY ix_scheduled_job_run_job_started "
                                  "ON scheduled_job_run (job_name, started_at DESC)"))
        self.assertEqual(self._row("ix_scheduled_job_run_job_started")[1], False)
        self._recreate("ix_scheduled_job_run_job_name")
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertIsNotNone(self._row("ix_scheduled_job_run_job_name"))
        self.assertTrue(any("ix_scheduled_job_run_job_name stays: the covering index is INVALID or not ready" in m
                            for m in logs.output), logs.output)

    def test_a_partial_covering_index_keeps_the_index(self):
        self.addCleanup(self._restore_advisory_cover)
        self._ddl("DROP INDEX ix_advisory_cve_eco_pkg")
        self._ddl("CREATE INDEX ix_advisory_cve_eco_pkg ON n_advisory_intel (cve, ecosystem, package_name) "
                  "WHERE cve IS NOT NULL")
        self._recreate("ix_n_advisory_intel_cve")
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertIsNotNone(self._row("ix_n_advisory_intel_cve"))
        self.assertTrue(any("ix_n_advisory_intel_cve stays: the covering index is partial" in m
                            for m in logs.output), logs.output)

    def test_a_covering_index_that_does_not_lead_with_the_column_keeps_the_index(self):
        self.addCleanup(self._restore_job_started)
        self._ddl("DROP INDEX ix_scheduled_job_run_job_started")
        self._ddl("CREATE INDEX ix_scheduled_job_run_job_started ON scheduled_job_run (started_at, job_name)")
        self._recreate("ix_scheduled_job_run_job_name")
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertIsNotNone(self._row("ix_scheduled_job_run_job_name"))
        self.assertTrue(any("ix_scheduled_job_run_job_name stays: the covering index does not lead with the same "
                            "columns" in m for m in logs.output), logs.output)

    def test_a_covering_index_with_another_sort_order_keeps_the_index(self):
        self.addCleanup(self._restore_job_started)
        self._ddl("DROP INDEX ix_scheduled_job_run_job_started")
        self._ddl("CREATE INDEX ix_scheduled_job_run_job_started ON scheduled_job_run (job_name DESC, started_at)")
        self._recreate("ix_scheduled_job_run_job_name")
        with self.assertLogs(LOGGER, level="WARNING"):
            self._run()
        self.assertIsNotNone(self._row("ix_scheduled_job_run_job_name"))

    def test_a_covering_index_with_another_operator_class_keeps_the_index(self):
        """`varchar_pattern_ops` serves LIKE, not `=` or ordering the way the default class does."""
        self.addCleanup(self._restore_advisory_cover)
        self._ddl("DROP INDEX ix_advisory_cve_eco_pkg")
        self._ddl("CREATE INDEX ix_advisory_cve_eco_pkg ON n_advisory_intel "
                  "(cve varchar_pattern_ops, ecosystem, package_name)")
        self._recreate("ix_n_advisory_intel_cve")
        with self.assertLogs(LOGGER, level="WARNING"):
            self._run()
        self.assertIsNotNone(self._row("ix_n_advisory_intel_cve"))

    def test_the_second_covering_index_is_used_when_the_first_is_gone(self):
        self.addCleanup(self._ddl, "ALTER TABLE api_token_scope ADD CONSTRAINT uq_api_token_scope_project "
                                   "UNIQUE (api_token_id, project_id)")
        self._ddl("ALTER TABLE api_token_scope DROP CONSTRAINT uq_api_token_scope_project")
        self._recreate("ix_api_token_scope_api_token_id")
        with self.assertLogs(LOGGER, level="INFO") as logs:
            self._run()
        self.assertIsNone(self._row("ix_api_token_scope_api_token_id"))
        self.assertTrue(any("dropped ix_api_token_scope_api_token_id (covered by uq_api_token_scope_portfolio)" in m
                            for m in logs.output), logs.output)

    def test_an_index_left_invalid_by_an_interrupted_drop_is_still_dropped(self):
        """The dropped side's `indisvalid` is deliberately not read: an interrupted `DROP INDEX CONCURRENTLY` leaves
        an INVALID index that the retry must finish dropping."""
        self._recreate("ix_scheduled_job_run_job_name")
        self._ddl("UPDATE pg_index SET indisvalid = false WHERE indexrelid = to_regclass('ix_scheduled_job_run_job_name')")
        self.assertEqual(self._row("ix_scheduled_job_run_job_name")[1], False)
        with self.assertLogs(LOGGER, level="INFO") as logs:
            self._run()
        self.assertIsNone(self._row("ix_scheduled_job_run_job_name"))
        self.assertTrue(any("dropped ix_scheduled_job_run_job_name (covered by" in m for m in logs.output),
                        logs.output)

    # -- what is never dropped -------------------------------------------------------------------------------------

    def test_an_index_that_backs_a_constraint_is_never_dropped(self):
        self._ddl("ALTER TABLE n_taxonomy ADD CONSTRAINT ix_n_taxonomy_standard UNIQUE (standard, version, code, id)")
        self.assertIsNotNone(self._row("ix_n_taxonomy_standard"))
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertIsNotNone(self._row("ix_n_taxonomy_standard"))
        self.assertTrue(any("ix_n_taxonomy_standard stays: it backs a constraint" in m for m in logs.output),
                        logs.output)
        self.db.session.rollback()
        self.assertEqual(self.db.session.execute(text(
            "SELECT count(*) FROM pg_constraint WHERE conname = 'ix_n_taxonomy_standard'")).scalar(), 1)

    def test_a_primary_key_index_is_never_dropped(self):
        from services.migration_service import _m237_index_info, _m237_skip_reason
        self.db.session.rollback()
        with self.db.engine.connect() as conn:
            pkey = _m237_index_info(conn, "n_taxonomy_pkey")
            cover = _m237_index_info(conn, "uq_taxonomy_std_ver_code")
        self.assertTrue(pkey["constrained"])
        self.assertEqual(_m237_skip_reason(pkey, cover, "n_taxonomy"), "it backs a constraint")

    def test_a_unique_index_is_never_dropped(self):
        self._ddl("CREATE UNIQUE INDEX ix_manual_scan_task_job_id ON manual_scan_task (job_id)")
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertTrue(self._row("ix_manual_scan_task_job_id")[2])
        self.assertTrue(any("ix_manual_scan_task_job_id stays: it is unique" in m for m in logs.output), logs.output)

    def test_a_partial_index_is_never_dropped(self):
        self._ddl("CREATE INDEX ix_manual_scan_job_status ON manual_scan_job (status) WHERE status <> 'queued'")
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertIsNotNone(self._row("ix_manual_scan_job_status"))
        self.assertTrue(any("ix_manual_scan_job_status stays: it is partial" in m for m in logs.output), logs.output)

    def test_an_index_with_another_operator_class_than_its_stand_in_is_kept(self):
        self._ddl("CREATE INDEX ix_n_taxonomy_standard ON n_taxonomy (standard varchar_pattern_ops)")
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertIsNotNone(self._row("ix_n_taxonomy_standard"))
        self.assertTrue(any("ix_n_taxonomy_standard stays: the covering index does not lead with the same columns"
                            in m for m in logs.output), logs.output)

    def test_an_index_with_an_expression_is_kept(self):
        self._ddl("CREATE INDEX ix_n_taxonomy_standard ON n_taxonomy (lower(standard))")
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertIsNotNone(self._row("ix_n_taxonomy_standard"))
        self.assertTrue(any("ix_n_taxonomy_standard stays: it has an expression" in m for m in logs.output),
                        logs.output)

    # -- the decision on its own -----------------------------------------------------------------------------------

    def test_the_skip_reasons(self):
        from services.migration_service import _m237_skip_reason

        def state(**changes):
            base = {"table": "t", "method": "btree", "usable": True, "valid": True, "unique": False,
                    "replident": False, "clustered": False, "partial": False, "expressions": False, "keys": 1,
                    "include": 0, "columns": (2,), "classes": (100,), "collations": (0,), "options": (0,),
                    "constrained": False}
            base.update(changes)
            return base

        def cover(**changes):
            return state(**{"keys": 2, "columns": (2, 3), "classes": (100, 100), "collations": (0, 0),
                            "options": (0, 0), **changes})
        self.assertIsNone(_m237_skip_reason(state(), cover(), "t"))
        self.assertIsNone(_m237_skip_reason(state(), cover(unique=True, constrained=True), "t"))
        self.assertIsNone(_m237_skip_reason(state(keys=2, columns=(2, 3), classes=(100, 100), collations=(0, 0),
                                                  options=(0, 0)), cover(), "t"))
        self.assertEqual(_m237_skip_reason(state(constrained=True), cover(), "t"), "it backs a constraint")
        self.assertEqual(_m237_skip_reason(state(unique=True), cover(), "t"), "it is unique")
        self.assertEqual(_m237_skip_reason(state(partial=True), cover(), "t"), "it is partial")
        self.assertEqual(_m237_skip_reason(state(expressions=True), cover(), "t"), "it has an expression")
        self.assertEqual(_m237_skip_reason(state(include=1), cover(), "t"), "it has INCLUDE columns")
        self.assertEqual(_m237_skip_reason(state(replident=True), cover(), "t"),
                         "it is the replica identity or clustering index")
        self.assertEqual(_m237_skip_reason(state(clustered=True), cover(), "t"),
                         "it is the replica identity or clustering index")
        self.assertEqual(_m237_skip_reason(state(method="hash"), cover(method="hash"), "t"), "it is not a btree index")
        self.assertEqual(_m237_skip_reason(state(method="gin"), cover(), "t"), "it is not a btree index")
        self.assertIn("not t", _m237_skip_reason(state(table="u"), cover(), "t"))
        self.assertEqual(_m237_skip_reason(state(), None, "t"), "the covering index does not exist")
        self.assertIn("not t", _m237_skip_reason(state(), cover(table="u"), "t"))
        self.assertEqual(_m237_skip_reason(state(), cover(usable=False, valid=False), "t"),
                         "the covering index is INVALID or not ready")
        self.assertEqual(_m237_skip_reason(state(), cover(usable=False), "t"),
                         "the covering index is INVALID or not ready")
        self.assertEqual(_m237_skip_reason(state(), cover(partial=True), "t"), "the covering index is partial")
        self.assertEqual(_m237_skip_reason(state(), cover(expressions=True), "t"),
                         "the covering index has an expression")
        self.assertEqual(_m237_skip_reason(state(), cover(method="hash"), "t"),
                         "the covering index uses another access method")
        self.assertEqual(_m237_skip_reason(state(keys=2, columns=(2, 3), classes=(100, 100), collations=(0, 0),
                                                 options=(0, 0)), state(), "t"),
                         "the covering index has fewer key columns")
        for field, value in (("columns", (3, 2)), ("classes", (101, 100)), ("collations", (950, 0)),
                             ("options", (1, 0))):
            self.assertEqual(_m237_skip_reason(state(), cover(**{field: value}), "t"),
                             "the covering index does not lead with the same columns", field)


if __name__ == "__main__":
    unittest.main()
