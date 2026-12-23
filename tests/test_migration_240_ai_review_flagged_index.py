"""Migration 240 (PERF-02-F4 step c): the partial index behind the brief's flagged-review list and count.

Pins: the index exists once, valid, partial and ordered `created_at DESC`; the model declares the same; the migration
can run again (also after a dropped or an INVALID leftover) and a re-run takes no lock; the two ORM queries the brief
issues (`ORDER BY created_at DESC LIMIT 10` and the count) can use it (EXPLAIN with seq scans disabled: on a few rows
the planner rightly prefers a seq scan, so the plan with them disabled is what shows that the index predicate is
implied by the query's WHERE and that the index order is the query's ORDER BY); the queries return the same rows with
the index and without it; and a row that is reverted, assessed or not flagged is not in the index.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from sqlalchemy import text

from tests import pg_support
from tests import sql_counter

MIGRATION = "240_ai_review_flagged_pending_index"
INDEX = "ix_ai_review_flagged_pending"


class Migration240FlaggedIndexTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()  # runs the migrations, 240 included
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

    def _row(self, name=INDEX):
        self.db.session.rollback()
        return self.db.session.execute(text(
            "SELECT c.relname, i.indisvalid, pg_get_indexdef(i.indexrelid) FROM pg_index i "
            "JOIN pg_class c ON c.oid = i.indrelid WHERE i.indexrelid = to_regclass(:name)"),
            {"name": name}).first()

    def _count_named(self, name=INDEX):
        return self.db.session.execute(text(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE c.relkind = 'i' AND c.relname = :name AND n.nspname = current_schema()"), {"name": name}).scalar()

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

    def _needs_validation(self):
        """The brief's filter, exactly as `routes/dashboard.py` writes it."""
        from models.dashboard import AIReview
        return (self.db.session.query(AIReview)
                .filter(AIReview.verdict == 'flagged', AIReview.reverted == False,  # noqa: E712
                        AIReview.human_assessment.is_(None)))

    def _seed(self, count=300):
        """`count` reviews: every 6th needs validation; the others are reverted, assessed, '' assessed, confirmed or
        pending, so that each predicate term excludes some rows."""
        from models.dashboard import AIReview
        self.db.session.query(AIReview).delete()
        base = datetime(2026, 10, 1)
        wanted = []
        for n in range(count):
            kind = n % 6
            review = AIReview(finding_id=n, status_type="false_p", user_email="ai@example.test",
                              created_at=base + timedelta(minutes=n), reverted=False, verdict="flagged")
            if kind == 1:
                review.reverted = True
            elif kind == 2:
                review.human_assessment = "correct"
            elif kind == 3:
                review.human_assessment = ""
            elif kind == 4:
                review.verdict = "confirmed"
            elif kind == 5:
                review.verdict = "pending"
            self.db.session.add(review)
            if kind == 0:
                wanted.append(n)
        self.db.session.commit()
        self.db.session.execute(text("ANALYZE ai_review"))
        self.db.session.commit()
        return wanted

    # -- the index -------------------------------------------------------------------------------------------------

    def test_the_index_is_valid_partial_and_ordered(self):
        row = self._row()
        self.assertEqual(row[:2], ("ai_review", True))
        definition = row[2]
        self.assertIn("(created_at DESC)", definition)
        self.assertIn("WHERE", definition)
        for part in ("verdict", "flagged", "reverted = false", "human_assessment IS NULL"):
            self.assertIn(part, definition)
        self.assertNotIn("UNIQUE", definition)

    def test_the_model_declares_the_same_index(self):
        from models.dashboard import AIReview
        from services.migration_service import M240_INDEX_NAME, M240_INDEX_WHERE
        self.assertEqual(M240_INDEX_NAME, INDEX)
        declared = next(i for i in AIReview.__table__.indexes if i.name == INDEX)
        self.assertEqual(str(declared.dialect_options["postgresql"]["where"]), M240_INDEX_WHERE)
        self.assertEqual([str(e) for e in declared.expressions], ["created_at DESC"])

    def test_it_is_recorded_once_and_after_239(self):
        from services.migration_service import _migration_list
        names = [name for name, _ in _migration_list()]
        self.assertEqual(names.index(MIGRATION), names.index("239_manual_scan_task_maven_missing_parents") + 1)
        self.assertEqual(sum(1 for n in names if n.startswith("240_")), 1)
        self.assertEqual(self._recorded(), 1)

    # -- re-runs ---------------------------------------------------------------------------------------------------

    def test_running_it_again_changes_nothing_and_takes_no_lock(self):
        from services.migration_service import _migrate_240_ai_review_flagged_pending_index, run_migrations
        before = self._row()
        with sql_counter.statements(self.db.engine) as seen:
            _migrate_240_ai_review_flagged_pending_index(self.app)  # directly, twice
            _migrate_240_ai_review_flagged_pending_index(self.app)
        self.assertFalse([s for s in seen if "CREATE INDEX" in s.upper() or "DROP INDEX" in s.upper()])
        run_migrations(self.app)  # through the runner, which skips it as applied
        self.assertEqual(self._row(), before)
        self.assertEqual(self._count_named(), 1)
        self.assertEqual(self._recorded(), 1)

    def test_a_dropped_index_comes_back(self):
        from services.migration_service import _migrate_240_ai_review_flagged_pending_index
        self.db.session.execute(text(f"DROP INDEX {INDEX}"))
        self.db.session.commit()
        self.assertIsNone(self._row())
        self.db.session.rollback()  # no transaction of ours may sit between the build and its snapshot wait
        _migrate_240_ai_review_flagged_pending_index(self.app)
        _migrate_240_ai_review_flagged_pending_index(self.app)
        self.assertEqual(self._row()[:2], ("ai_review", True))
        self.assertEqual(self._count_named(), 1)

    def test_an_invalid_leftover_is_rebuilt(self):
        """An interrupted CONCURRENTLY build leaves an INVALID index: made here by a unique build over duplicates."""
        from models.dashboard import AIReview
        from services.migration_service import M240_INDEX_WHERE, _migrate_240_ai_review_flagged_pending_index
        self.db.session.query(AIReview).delete()
        same = datetime(2026, 10, 2, 12, 0, 0)
        for n in range(2):
            self.db.session.add(AIReview(finding_id=900 + n, status_type="false_p", user_email="a@example.test",
                                         verdict="flagged", reverted=False, created_at=same))
        self.db.session.commit()
        self.db.session.execute(text(f"DROP INDEX {INDEX}"))
        self.db.session.commit()
        with self.db.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            with self.assertRaises(Exception):
                conn.execute(text(f"CREATE UNIQUE INDEX CONCURRENTLY {INDEX} ON ai_review (created_at DESC) "
                                  f"WHERE {M240_INDEX_WHERE}"))
        self.assertEqual(self._row()[1], False)
        _migrate_240_ai_review_flagged_pending_index(self.app)
        row = self._row()
        self.assertEqual(row[:2], ("ai_review", True))
        self.assertNotIn("UNIQUE", row[2])
        self.db.session.query(AIReview).delete()
        self.db.session.commit()

    # -- the queries -----------------------------------------------------------------------------------------------

    def test_the_flagged_list_can_use_the_index_without_a_sort(self):
        self._seed()
        query = self._needs_validation().order_by(self._order()).limit(10)
        plan = self._explain(self._literal(query))
        self.assertIn(INDEX, plan)
        self.assertNotIn("Sort", plan)  # the index order is the list's order

    def test_the_flagged_count_can_use_the_index(self):
        self._seed()
        # the brief's `.count()` is `SELECT count(*) FROM (<the filtered select>) AS anon_1`
        with sql_counter.statements(self.db.engine, kinds=("select",)) as seen:
            self._needs_validation().count()
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0].lstrip().lower().startswith("select count(*)"), seen[0])
        plan = self._explain("SELECT count(*) FROM (" + self._literal(self._needs_validation()) + ") AS anon_1")
        self.assertIn(INDEX, plan)

    def _order(self):
        from models.dashboard import AIReview
        return AIReview.created_at.desc()

    def test_the_queries_return_the_same_rows_with_and_without_the_index(self):
        from models.dashboard import AIReview
        from services.migration_service import _migrate_240_ai_review_flagged_pending_index
        wanted = self._seed()
        newest_first = sorted(wanted, reverse=True)[:10]

        def read():
            self.db.session.expire_all()
            listing = [r.finding_id for r in self._needs_validation().order_by(AIReview.created_at.desc())
                       .limit(10).all()]
            return listing, self._needs_validation().count()

        with_index = read()
        self.assertEqual(with_index, (newest_first, len(wanted)))
        self.db.session.rollback()
        self.db.session.execute(text(f"DROP INDEX {INDEX}"))
        self.db.session.commit()
        try:
            self.assertEqual(read(), with_index)
        finally:
            self.db.session.rollback()
            _migrate_240_ai_review_flagged_pending_index(self.app)
        self.assertEqual(read(), with_index)

    def test_only_the_rows_that_need_validation_are_in_the_index(self):
        self._seed()  # ends with ANALYZE, which counts the index's entries
        in_index = self.db.session.execute(text(
            "SELECT reltuples FROM pg_class WHERE oid = to_regclass(:n)"), {"n": INDEX}).scalar()
        self.assertEqual(int(in_index), 50)  # 300 rows, every 6th needs validation


if __name__ == "__main__":
    unittest.main()
