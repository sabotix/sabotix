"""Migration 238 (posture page): a btree index on `n_vuln_intel (updated_at)` for `max(updated_at)`.

Pins: the index exists, is valid and plain on `updated_at`; the model declares the same; the migration can run again
(also after a dropped or an INVALID leftover index) and a re-run issues no DDL; 238 is recorded once, right after 237;
and the posture page's read (`metrics_snapshot_service._intel_updated_at`: `max(updated_at)`) can use the index (EXPLAIN
with seq scans disabled: on a few hundred rows the planner rightly prefers a seq scan, so the plan with them disabled
is what shows that the index serves the query).
"""
import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from sqlalchemy import func, text

from tests import pg_support
from tests import sql_counter

MIGRATION = "238_vuln_intel_updated_at_index"
INDEX = "ix_n_vuln_intel_updated_at"


class Migration238VulnIntelUpdatedAtTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()  # runs the migrations, 238 included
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

    # -- helpers ---------------------------------------------------------------------------------------------------

    def _row(self):
        return self.db.session.execute(text(
            "SELECT c.relname, i.indisvalid, pg_get_indexdef(i.indexrelid) FROM pg_index i "
            "JOIN pg_class c ON c.oid = i.indrelid WHERE i.indexrelid = to_regclass(:name)"),
            {"name": INDEX}).first()

    def _count_named(self):
        return self.db.session.execute(text(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE c.relkind = 'i' AND c.relname = :name AND n.nspname = current_schema()"), {"name": INDEX}).scalar()

    def _recorded(self):
        return self.db.session.execute(text("SELECT count(*) FROM migration_history WHERE name = :n"),
                                       {"n": MIGRATION}).scalar()

    def _explain(self, sql):
        self.db.session.execute(text("SET LOCAL enable_seqscan = off"))
        plan = "\n".join(r[0] for r in self.db.session.execute(text("EXPLAIN " + sql)))
        self.db.session.rollback()
        return plan

    def _literal(self, query):
        return str(query.statement.compile(dialect=self.db.engine.dialect, compile_kwargs={"literal_binds": True}))

    # -- the index -------------------------------------------------------------------------------------------------

    def test_the_index_is_valid_and_plain(self):
        row = self._row()
        self.assertEqual(row[:2], ("n_vuln_intel", True))
        self.assertIn("USING btree (updated_at)", row[2])
        self.assertNotIn("WHERE", row[2])
        self.assertNotIn("UNIQUE", row[2])

    def test_the_model_declares_the_same_index(self):
        from models.native import NativeVulnIntel
        index = next(i for i in NativeVulnIntel.__table__.indexes if i.name == INDEX)
        self.assertEqual([c.name for c in index.columns], ["updated_at"])
        self.assertFalse(index.unique)
        from services.migration_service import M238_INDEX_NAME
        self.assertEqual(M238_INDEX_NAME, INDEX)

    def test_it_is_recorded_once_and_after_237(self):
        from services.migration_service import _migration_list
        names = [name for name, _ in _migration_list()]
        self.assertEqual(names.index(MIGRATION), names.index("237_drop_prefix_redundant_indexes") + 1)
        self.assertEqual(sum(1 for n in names if n.startswith("238_")), 1)
        self.assertEqual(self._recorded(), 1)

    # -- re-runs ---------------------------------------------------------------------------------------------------

    def test_running_it_again_changes_nothing_and_issues_no_ddl(self):
        from services.migration_service import _migrate_238_vuln_intel_updated_at_index, run_migrations
        before = self._row()
        with sql_counter.statements(self.db.engine) as seen:
            _migrate_238_vuln_intel_updated_at_index(self.app)  # directly, twice
            _migrate_238_vuln_intel_updated_at_index(self.app)
        self.assertFalse([s for s in seen if "CREATE INDEX" in s.upper() or "DROP INDEX" in s.upper()])
        run_migrations(self.app)  # through the runner, which skips it as applied
        self.assertEqual(self._row(), before)
        self.assertEqual(self._count_named(), 1)
        self.assertEqual(self._recorded(), 1)

    def test_a_dropped_index_comes_back(self):
        from services.migration_service import _migrate_238_vuln_intel_updated_at_index
        self.db.session.execute(text(f"DROP INDEX {INDEX}"))
        self.db.session.commit()
        self.assertIsNone(self._row())
        self.db.session.rollback()  # no transaction of ours may sit between the build and its snapshot wait
        _migrate_238_vuln_intel_updated_at_index(self.app)
        _migrate_238_vuln_intel_updated_at_index(self.app)
        self.assertEqual(self._row()[:2], ("n_vuln_intel", True))
        self.assertEqual(self._count_named(), 1)

    def test_an_invalid_leftover_is_rebuilt(self):
        """An interrupted CONCURRENTLY build leaves an INVALID index: made here by a unique build over duplicates."""
        from models.native import NativeVulnIntel
        from services.migration_service import _migrate_238_vuln_intel_updated_at_index
        stamp = datetime(2026, 1, 1, 12, 0, 0)
        self.db.session.add_all([NativeVulnIntel(cve="CVE-2026-0001", updated_at=stamp),
                                 NativeVulnIntel(cve="CVE-2026-0002", updated_at=stamp)])
        self.db.session.commit()
        self.db.session.execute(text(f"DROP INDEX {INDEX}"))
        self.db.session.commit()
        with self.db.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            with self.assertRaises(Exception):
                conn.execute(text(f"CREATE UNIQUE INDEX CONCURRENTLY {INDEX} ON n_vuln_intel (updated_at)"))
        self.assertEqual(self._row()[1], False)
        self.db.session.rollback()
        _migrate_238_vuln_intel_updated_at_index(self.app)
        row = self._row()
        self.assertEqual(row[:2], ("n_vuln_intel", True))
        self.assertNotIn("UNIQUE", row[2])
        self.assertEqual(self._count_named(), 1)
        self.db.session.query(NativeVulnIntel).delete()
        self.db.session.commit()

    # -- the reader can use it -------------------------------------------------------------------------------------

    def test_the_posture_pages_max_read_can_use_the_index(self):
        from models.native import NativeVulnIntel
        base = datetime(2026, 1, 1)
        self.db.session.add_all([NativeVulnIntel(cve=f"CVE-2026-{n:05d}", updated_at=base + timedelta(minutes=n))
                                 for n in range(300)])
        self.db.session.commit()
        self.db.session.execute(text("ANALYZE n_vuln_intel"))
        self.db.session.commit()
        query = self.db.session.query(func.max(NativeVulnIntel.updated_at))
        plan = self._explain(self._literal(query))
        self.assertIn(INDEX, plan)
        self.assertNotIn("Seq Scan", plan)
        # the function itself returns the newest stamp
        from services.metrics_snapshot_service import _intel_updated_at
        self.assertEqual(self.db.session.query(func.max(NativeVulnIntel.updated_at)).scalar(),
                         base + timedelta(minutes=299))
        self.assertIsNotNone(_intel_updated_at(self.db.session))
        self.db.session.query(NativeVulnIntel).delete()
        self.db.session.commit()


if __name__ == "__main__":
    unittest.main()
