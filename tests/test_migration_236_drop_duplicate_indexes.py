"""Migration 236 (latency report fix 14): the second index of each pair on the same columns is dropped.

Pins: after migrating, exactly one index per pair remains and it is the one the model declares (the fresh-database
path: `create_all`, then the old migrations recreate some `idx_*` names, then 236 drops them); the superseded
`idx_finding_priority_date` is gone; a re-run issues no DROP; a duplicate that comes back is dropped again; an index
that backs a constraint is never dropped; a "pair" whose definitions differ (columns, predicate, uniqueness in the
wrong direction), whose kept index is missing, or whose superseding index is missing is skipped with a warning.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from sqlalchemy import text

from tests import pg_support
from tests import sql_counter

MIGRATION = "236_drop_duplicate_indexes"
LOGGER = "services.migration_service"


class Migration236DropDuplicateIndexesTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()  # runs the migrations, 236 included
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
        """Leave the schema as the migration made it, whatever a test did."""
        from services.migration_service import (M236_DUPLICATE_INDEXES, M236_SUPERSEDED_INDEX,
                                                _migrate_234_perf_workbench_sort_and_ai_review_indexes,
                                                _migrate_236_drop_duplicate_indexes)
        missing = [(kept, table) for _dropped, kept, table in M236_DUPLICATE_INDEXES if self._row(kept) is None]
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE n_test_import DROP CONSTRAINT IF EXISTS idx_test_import_test_id"))
            for kept, table in missing:
                conn.execute(text(f"CREATE INDEX {kept} ON {table} ({self._DEFINITIONS[kept]})"))
            for dropped, _kept, _table in M236_DUPLICATE_INDEXES + (M236_SUPERSEDED_INDEX,):
                conn.execute(text(f"DROP INDEX IF EXISTS {dropped}"))  # what a skipping test left behind
        _migrate_234_perf_workbench_sort_and_ai_review_indexes(self.app)
        _migrate_236_drop_duplicate_indexes(self.app)
        for dropped, _kept, _table in M236_DUPLICATE_INDEXES + (M236_SUPERSEDED_INDEX,):
            self.assertIsNone(self._row(dropped), dropped)

    # What each kept index covers, for rebuilding one a test dropped.
    _DEFINITIONS = {
        "ix_n_finding_test_id": "test_id",
        "ix_n_environment_project_id": "project_id",
        "ix_n_test_environment_id": "environment_id",
        "ix_n_finding_advisory_verdict_cve": "cve",
        "ix_n_finding_advisory_verdict_verdict": "verdict",
        "ix_n_finding_advisory_verdict_ecosystem": "ecosystem",
        "ix_n_test_import_artifact_hash": "artifact_hash",
        "ix_n_test_import_test_id": "test_id",
        "ix_n_no_fix_auto_ra_finding_id": "finding_id",
        "ix_n_no_fix_auto_ra_risk_acceptance_id": "risk_acceptance_id",
        "ix_n_no_fix_auto_ra_next_check_at": "next_check_at",
    }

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
        from services.migration_service import _migrate_236_drop_duplicate_indexes
        self.db.session.rollback()  # no transaction of ours may sit between a CONCURRENTLY statement and its wait
        _migrate_236_drop_duplicate_indexes(self.app)

    def _recreate(self, dropped, kept, table):
        """Put `dropped` back as a plain index on the kept index's definition."""
        self._ddl(f"CREATE INDEX {dropped} ON {table} ({self._DEFINITIONS[kept]})")

    # -- the end state ---------------------------------------------------------------------------------------------

    def test_one_index_per_pair_remains_and_it_is_the_one_the_model_declares(self):
        from models import db
        from services.migration_service import M236_DUPLICATE_INDEXES
        self.assertEqual(len(M236_DUPLICATE_INDEXES), 11)
        for dropped, kept, table in M236_DUPLICATE_INDEXES:
            declared = {str(i.name) for i in db.metadata.tables[table].indexes}
            self.assertIn(kept, declared, f"{table}: the model must declare {kept}")
            self.assertNotIn(dropped, declared, f"{table}: the model must not declare {dropped}")
            self.assertIsNone(self._row(dropped), dropped)
            row = self._row(kept)
            self.assertIsNotNone(row, kept)
            self.assertEqual(row[:2], (table, True), kept)

    def test_the_superseded_priority_index_is_gone_and_its_successor_stays(self):
        self.assertIsNone(self._row("idx_finding_priority_date"))
        self.assertEqual(self._row("ix_n_finding_open_priority_date")[:2], ("n_finding", True))

    def test_the_advisory_verdict_model_declares_no_second_copy(self):
        from models.native import NativeFindingAdvisoryVerdict
        names = {str(i.name) for i in NativeFindingAdvisoryVerdict.__table__.indexes}
        self.assertEqual({n for n in names if n.startswith("ix_finding_adv_verdict_")},
                         {"ix_finding_adv_verdict_cpe_result"})
        self.assertLessEqual({"ix_n_finding_advisory_verdict_cve", "ix_n_finding_advisory_verdict_verdict",
                              "ix_n_finding_advisory_verdict_ecosystem"}, names)

    def test_it_is_recorded_once_and_after_235(self):
        from services.migration_service import _migration_list
        names = [name for name, _ in _migration_list()]
        # 236 needs 234's index (the superseded one is dropped only when it is valid); 235 sits between them.
        self.assertGreater(names.index(MIGRATION), names.index("234_perf_workbench_sort_and_ai_review_indexes"))
        self.assertEqual(names.index(MIGRATION), names.index("235_create_product_snapshot_weekly_rollup") + 1)
        self.assertEqual(sum(1 for n in names if n.startswith("236_")), 1)
        self.db.session.rollback()
        self.assertEqual(self.db.session.execute(text("SELECT count(*) FROM migration_history WHERE name = :n"),
                                                 {"n": MIGRATION}).scalar(), 1)

    # -- re-runs ---------------------------------------------------------------------------------------------------

    def test_a_rerun_issues_no_drop_and_changes_nothing(self):
        from services.migration_service import M236_DUPLICATE_INDEXES, run_migrations
        names = [k for _d, k, _t in M236_DUPLICATE_INDEXES] + ["ix_n_finding_open_priority_date"]
        before = [self._row(n) for n in names]
        with sql_counter.statements(self.db.engine) as seen:
            self._run()
            self._run()
        self.assertFalse([s for s in seen if "DROP INDEX" in s.upper() or "CREATE INDEX" in s.upper()], seen)
        run_migrations(self.app)  # through the runner, which skips it as applied
        self.assertEqual([self._row(n) for n in names], before)

    def test_a_duplicate_that_comes_back_is_dropped_again_with_one_drop_each(self):
        from services.migration_service import M236_DUPLICATE_INDEXES
        for dropped, kept, table in M236_DUPLICATE_INDEXES:
            self._recreate(dropped, kept, table)
            self.assertIsNotNone(self._row(dropped), dropped)
        with sql_counter.statements(self.db.engine) as seen:
            self._run()
        drops = [s for s in seen if "DROP INDEX" in s.upper()]
        self.assertEqual(len(drops), len(M236_DUPLICATE_INDEXES), drops)
        for dropped, kept, _table in M236_DUPLICATE_INDEXES:
            self.assertIsNone(self._row(dropped), dropped)
            self.assertIsNotNone(self._row(kept), kept)
            self.assertEqual(sum(1 for s in drops if dropped in s), 1, dropped)
            self.assertFalse([s for s in drops if kept in s], kept)

    def test_a_unique_kept_index_lets_the_plain_duplicate_go(self):
        """`ix_n_no_fix_auto_ra_finding_id` is unique on a fresh `create_all`; a plain copy of it is redundant."""
        self._ddl("DROP INDEX ix_n_no_fix_auto_ra_finding_id")
        self._ddl("CREATE UNIQUE INDEX ix_n_no_fix_auto_ra_finding_id ON n_no_fix_auto_ra (finding_id)")
        self._recreate("idx_no_fix_auto_ra_finding_id", "ix_n_no_fix_auto_ra_finding_id", "n_no_fix_auto_ra")
        self._run()
        self.assertIsNone(self._row("idx_no_fix_auto_ra_finding_id"))
        self.assertTrue(self._row("ix_n_no_fix_auto_ra_finding_id")[2])

    # -- what is never dropped -------------------------------------------------------------------------------------

    def test_an_index_that_backs_a_constraint_is_never_dropped(self):
        self._ddl("ALTER TABLE n_test_import ADD CONSTRAINT idx_test_import_test_id UNIQUE (test_id)")
        self.assertIsNotNone(self._row("idx_test_import_test_id"))
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertIsNotNone(self._row("idx_test_import_test_id"))
        self.assertTrue(any("idx_test_import_test_id stays: it backs a constraint" in m for m in logs.output),
                        logs.output)
        self.db.session.rollback()
        self.assertEqual(self.db.session.execute(text(
            "SELECT count(*) FROM pg_constraint WHERE conname = 'idx_test_import_test_id'")).scalar(), 1)

    def test_a_primary_key_index_is_never_dropped(self):
        """The same guard for a primary key: the table's own pkey index, pretended to be a duplicate by the helper."""
        from services.migration_service import _m236_index_state, _m236_skip_reason
        self.db.session.rollback()
        with self.db.engine.connect() as conn:
            pkey = _m236_index_state(conn, "n_finding_pkey")
            kept = _m236_index_state(conn, "ix_n_finding_test_id")
        self.assertTrue(pkey["constrained"])
        self.assertEqual(_m236_skip_reason(pkey, kept, "n_finding"), "it backs a constraint")

    def test_a_pair_with_different_columns_is_skipped(self):
        self._ddl("CREATE INDEX idx_finding_test_id ON n_finding (test_id, date)")
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertIsNotNone(self._row("idx_finding_test_id"))
        self.assertTrue(any("idx_finding_test_id stays: the definitions differ" in m for m in logs.output),
                        logs.output)

    def test_a_pair_with_a_different_predicate_is_skipped(self):
        self._ddl("CREATE INDEX idx_environment_project_id ON n_environment (project_id) WHERE project_id IS NOT NULL")
        with self.assertLogs(LOGGER, level="WARNING"):
            self._run()
        self.assertIsNotNone(self._row("idx_environment_project_id"))

    def test_a_unique_duplicate_of_a_plain_kept_index_is_skipped(self):
        self._ddl("CREATE UNIQUE INDEX idx_test_environment_id ON n_test (environment_id)")
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertIsNotNone(self._row("idx_test_environment_id"))
        self.assertTrue(any("idx_test_environment_id stays: it is unique and the index to keep is not" in m
                            for m in logs.output), logs.output)

    def test_a_missing_kept_index_keeps_the_duplicate(self):
        self._ddl("DROP INDEX ix_n_test_environment_id")
        self._ddl("CREATE INDEX idx_test_environment_id ON n_test (environment_id)")
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertIsNotNone(self._row("idx_test_environment_id"))
        self.assertTrue(any("the index to keep does not exist" in m for m in logs.output), logs.output)

    def test_the_priority_index_stays_while_its_successor_is_missing(self):
        self._ddl("DROP INDEX ix_n_finding_open_priority_date")
        self._ddl("CREATE INDEX idx_finding_priority_date ON n_finding (priority, date)")
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            self._run()
        self.assertIsNotNone(self._row("idx_finding_priority_date"))
        self.assertTrue(any("idx_finding_priority_date stays: the index to keep does not exist" in m
                            for m in logs.output), logs.output)

    def test_the_priority_index_goes_once_its_successor_is_valid(self):
        self._ddl("CREATE INDEX idx_finding_priority_date ON n_finding (priority, date)")
        self._run()
        self.assertIsNone(self._row("idx_finding_priority_date"))
        self.assertEqual(self._row("ix_n_finding_open_priority_date")[:2], ("n_finding", True))

    # -- the decision on its own -----------------------------------------------------------------------------------

    def test_the_skip_reasons(self):
        from services.migration_service import _m236_skip_reason

        def state(**changes):
            base = {"table": "t", "valid": True, "unique": False, "definition": "t USING btree (a)",
                    "constrained": False}
            base.update(changes)
            return base
        self.assertIsNone(_m236_skip_reason(state(), state(), "t"))
        self.assertIsNone(_m236_skip_reason(state(), state(unique=True), "t"))
        self.assertEqual(_m236_skip_reason(state(constrained=True), state(), "t"), "it backs a constraint")
        self.assertEqual(_m236_skip_reason(state(), None, "t"), "the index to keep does not exist")
        self.assertEqual(_m236_skip_reason(state(), state(valid=False), "t"), "the index to keep is INVALID")
        self.assertEqual(_m236_skip_reason(state(), state(definition="t USING btree (b)"), "t"),
                         "the definitions differ")
        self.assertEqual(_m236_skip_reason(state(), state(definition="t USING hash (a)"), "t"),
                         "the definitions differ")
        self.assertEqual(_m236_skip_reason(state(unique=True), state(), "t"),
                         "it is unique and the index to keep is not")
        self.assertIn("not t", _m236_skip_reason(state(table="u"), state(), "t"))
        self.assertIn("not t", _m236_skip_reason(state(), state(table="u"), "t"))
        self.assertIsNone(_m236_skip_reason(state(), state(definition="different"), "t", compare=False))
        self.assertEqual(_m236_skip_reason(state(), state(valid=False), "t", compare=False),
                         "the index to keep is INVALID")


if __name__ == "__main__":
    unittest.main()
