"""Migration 234 (latency report fixes 5 and 9): the workbench sort index and two `ai_review` indexes.

Pins: the three indexes exist, are valid and have the intended columns and predicate; the models declare the same;
the migration can run again (also after a dropped or an INVALID leftover index) and a re-run takes no lock; the
default workbench page query can use `ix_n_finding_open_priority_date` (EXPLAIN with seq scans disabled: on a few
hundred rows the planner rightly prefers a seq scan, so the plan with them disabled is what shows that the index
predicate is implied by the query's WHERE and that the index order is the query's ORDER BY); the precheck lookup and
the `created_at` ordering can use the `ai_review` indexes; and the workbench page (`with_source=False`) no longer
selects the wide text columns.
"""
import uuid
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from sqlalchemy import desc, text

from tests import pg_support
from tests import sql_counter

MIGRATION = "234_perf_workbench_sort_and_ai_review_indexes"
FINDING_INDEX = "ix_n_finding_open_priority_date"
STATUS_INDEX = "ix_ai_review_status_decision"
CREATED_INDEX = "ix_ai_review_created_at"
ALL_NAMES = (FINDING_INDEX, STATUS_INDEX, CREATED_INDEX)


class Migration234PerfIndexesTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()  # runs the migrations, 234 included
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

    def _row(self, name):
        return self.db.session.execute(text(
            "SELECT c.relname, i.indisvalid, pg_get_indexdef(i.indexrelid) FROM pg_index i "
            "JOIN pg_class c ON c.oid = i.indrelid WHERE i.indexrelid = to_regclass(:name)"),
            {"name": name}).first()

    def _count_named(self, name):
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

    # -- the indexes -----------------------------------------------------------------------------------------------

    def test_the_finding_index_is_valid_ordered_and_partial(self):
        row = self._row(FINDING_INDEX)
        self.assertEqual(row[:2], ("n_finding", True))
        definition = row[2]
        self.assertIn("(priority DESC NULLS LAST, date DESC)", definition)
        for part in ("active", "mitigated IS NULL", "NOT false_p", "NOT duplicate", "NOT out_of_scope",
                     "NOT risk_accepted"):
            self.assertIn(part, definition)
        self.assertNotIn("cwe", definition)
        self.assertNotIn("max(", definition.lower())
        self.assertNotIn("min(", definition.lower())

    def test_the_ai_review_indexes_are_valid_and_plain(self):
        status = self._row(STATUS_INDEX)
        self.assertEqual(status[:2], ("ai_review", True))
        self.assertIn("(status_type, decision_ref)", status[2])
        self.assertNotIn("WHERE", status[2])
        created = self._row(CREATED_INDEX)
        self.assertEqual(created[:2], ("ai_review", True))
        self.assertIn("(created_at)", created[2])
        self.assertNotIn("WHERE", created[2])

    def test_the_models_declare_the_same_indexes(self):
        from models.dashboard import AIReview
        from models.native import NativeFinding
        from services.migration_service import M234_FINDING_OPEN_WHERE, M234_INDEXES
        self.assertEqual([name for name, *_ in M234_INDEXES], list(ALL_NAMES))
        finding = next(i for i in NativeFinding.__table__.indexes if i.name == FINDING_INDEX)
        self.assertEqual(str(finding.dialect_options["postgresql"]["where"]), M234_FINDING_OPEN_WHERE)
        self.assertEqual([str(e) for e in finding.expressions], ["priority DESC NULLS LAST", "date DESC"])
        by_name = {i.name: i for i in AIReview.__table__.indexes}
        self.assertEqual([c.name for c in by_name[STATUS_INDEX].columns], ["status_type", "decision_ref"])
        self.assertEqual([c.name for c in by_name[CREATED_INDEX].columns], ["created_at"])

    def test_the_finding_predicate_is_the_robust_active_filter(self):
        """Every condition of `_robust_active_filter()` is in the index predicate, and nothing else."""
        from services.findings_service import FindingsService
        from services.migration_service import M234_FINDING_OPEN_WHERE
        rendered = str(FindingsService._robust_active_filter().compile(dialect=self.db.engine.dialect))
        for column in ("active", "mitigated", "false_p", "duplicate", "out_of_scope", "risk_accepted"):
            self.assertIn(f"n_finding.{column}", rendered)
            self.assertIn(column, M234_FINDING_OPEN_WHERE)
        self.assertEqual(M234_FINDING_OPEN_WHERE.count(" AND ") + 1, 6)

    def test_it_is_recorded_once_and_after_233(self):
        from services.migration_service import _migration_list
        names = [name for name, _ in _migration_list()]
        self.assertEqual(names.index(MIGRATION), names.index("233_finding_cwe_open_index") + 1)
        self.assertEqual(sum(1 for n in names if n.startswith("234_")), 1)
        self.assertEqual(self._recorded(), 1)

    # -- re-runs ---------------------------------------------------------------------------------------------------

    def test_running_it_again_changes_nothing_and_takes_no_lock(self):
        from services.migration_service import _migrate_234_perf_workbench_sort_and_ai_review_indexes, run_migrations
        before = [self._row(n) for n in ALL_NAMES]
        with sql_counter.statements(self.db.engine) as seen:
            _migrate_234_perf_workbench_sort_and_ai_review_indexes(self.app)  # directly, twice
            _migrate_234_perf_workbench_sort_and_ai_review_indexes(self.app)
        self.assertFalse([s for s in seen if "CREATE INDEX" in s.upper() or "DROP INDEX" in s.upper()])
        run_migrations(self.app)  # through the runner, which skips it as applied
        self.assertEqual([self._row(n) for n in ALL_NAMES], before)
        for name in ALL_NAMES:
            self.assertEqual(self._count_named(name), 1)
        self.assertEqual(self._recorded(), 1)

    def test_a_dropped_index_comes_back(self):
        from services.migration_service import _migrate_234_perf_workbench_sort_and_ai_review_indexes
        for name in ALL_NAMES:
            self.db.session.execute(text(f"DROP INDEX {name}"))
        self.db.session.commit()
        for name in ALL_NAMES:
            self.assertIsNone(self._row(name))
        self.db.session.rollback()  # no transaction of ours may sit between the build and its snapshot wait
        _migrate_234_perf_workbench_sort_and_ai_review_indexes(self.app)
        _migrate_234_perf_workbench_sort_and_ai_review_indexes(self.app)
        for name, table in zip(ALL_NAMES, ("n_finding", "ai_review", "ai_review")):
            self.assertEqual(self._row(name)[:2], (table, True))
            self.assertEqual(self._count_named(name), 1)

    def test_an_invalid_leftover_is_rebuilt(self):
        """An interrupted CONCURRENTLY build leaves an INVALID index: made here by a unique build over duplicates."""
        from models.dashboard import AIReview
        from services.migration_service import _migrate_234_perf_workbench_sort_and_ai_review_indexes
        for _ in range(2):
            self.db.session.add(AIReview(finding_id=1, status_type="risk_accepted_precheck", user_email="a@example.test",
                                         verdict="confirmed", decision_ref="ra_precheck:dup"))
        self.db.session.commit()
        self.db.session.execute(text(f"DROP INDEX {STATUS_INDEX}"))
        self.db.session.commit()
        with self.db.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            with self.assertRaises(Exception):
                conn.execute(text(f"CREATE UNIQUE INDEX CONCURRENTLY {STATUS_INDEX} ON ai_review "
                                  f"(status_type, decision_ref)"))
        self.assertEqual(self._row(STATUS_INDEX)[1], False)
        self.db.session.rollback()
        _migrate_234_perf_workbench_sort_and_ai_review_indexes(self.app)
        row = self._row(STATUS_INDEX)
        self.assertEqual(row[:2], ("ai_review", True))
        self.assertNotIn("UNIQUE", row[2])
        self.db.session.query(AIReview).delete()
        self.db.session.commit()

    # -- the queries can use them ----------------------------------------------------------------------------------

    def _seed_findings(self, count=400):
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
        # A unique name per call: two tests seed in the same class-scoped schema and n_product.name is unique.
        project = NativeProject(name=f"perf234-{uuid.uuid4().hex[:8]}")
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name="prod", product_id=project.id)
        self.db.session.add(env)
        self.db.session.flush()
        test = NativeTest(environment_id=env.id)
        self.db.session.add(test)
        self.db.session.flush()
        today = date.today()
        for n in range(count):
            self.db.session.add(NativeFinding(
                test_id=test.id, title=f"perf234 {n}", severity="High", description="d" * 50,
                priority=(n % 7) if n % 5 else None, date=today - timedelta(days=n % 60),
                active=bool(n % 4), mitigated=None if n % 4 else datetime.now(timezone.utc).replace(tzinfo=None)))
        self.db.session.commit()
        self.db.session.execute(text("ANALYZE n_finding"))
        self.db.session.commit()
        return test.id

    def test_the_default_workbench_page_can_use_the_sort_index(self):
        from models.native import NativeFinding
        from services.findings_service import FindingsService
        self._seed_findings()
        query = (FindingsService(self.db.session)._build_findings_query(active_only=True)
                 .order_by(desc(NativeFinding.priority).nulls_last(), NativeFinding.date.desc())
                 .limit(50).offset(100).with_entities(NativeFinding.id))
        plan = self._explain(self._literal(query))
        self.assertIn(FINDING_INDEX, plan)
        self.assertNotIn("Sort", plan)  # the index order is the page order: no sort step

    def test_the_precheck_lookup_and_the_created_at_order_can_use_the_ai_review_indexes(self):
        from models.dashboard import AIReview
        precheck = (self.db.session.query(AIReview.id)
                    .filter(AIReview.status_type == "risk_accepted_precheck",
                            AIReview.decision_ref.in_(["ra_precheck:1", "ra_precheck:2"]))
                    .order_by(AIReview.created_at.desc(), AIReview.id.desc()))
        self.assertIn(STATUS_INDEX, self._explain(self._literal(precheck)))
        newest = (self.db.session.query(AIReview.id).order_by(AIReview.created_at.desc()).limit(10))
        self.assertIn(CREATED_INDEX, self._explain(self._literal(newest)))
        since = self.db.session.query(AIReview.id).filter(AIReview.created_at >= datetime(2026, 1, 1))
        self.assertIn(CREATED_INDEX, self._explain(self._literal(since)))

    # -- the page's column list ------------------------------------------------------------------------------------

    def test_the_workbench_page_selects_no_wide_columns_and_keeps_its_rows(self):
        from services.findings_service import FindingsService
        self._seed_findings(60)
        service = FindingsService(self.db.session)
        with sql_counter.statements(self.db.engine, kinds=("select",)) as page_seen:
            rows, total = service.get_all_findings(active_only=True, page=1, per_page=20, with_source=False)
        self.assertEqual(len(rows), 20)
        self.assertGreater(total, 20)
        wide = ("n_finding.description", "n_finding.mitigation", "n_finding.steps_to_reproduce", "n_finding.refs")
        # The page is two statements since the findings-workbench speed-up: the ordered, limited ids, then the rows by
        # id (the COUNT, a subquery over the entity, is neither).
        id_statements = [s for s in page_seen if "LIMIT" in s and "FROM n_finding" in s]
        row_statements = [s for s in page_seen if "FROM n_finding" in s and "n_finding.id IN" in s]
        self.assertEqual(len(id_statements), 1, page_seen)
        self.assertEqual(len(row_statements), 1, page_seen)
        for column in wide:
            self.assertNotIn(column, id_statements[0])
            self.assertNotIn(column, row_statements[0])
        self.assertNotIn("n_finding.title", id_statements[0])
        self.assertIn("n_finding.title", row_statements[0])
        # no lazy load of a deferred column: no statement reads one finding by its id
        self.assertFalse([s for s in page_seen if "WHERE n_finding.id = " in s], page_seen)
        first = rows[0]
        for key in ("id", "title", "severity", "active", "mitigated", "date", "component_name", "sla_expiration_date",
                    "verified", "false_p", "duplicate", "out_of_scope", "risk_accepted", "priority", "risk_level",
                    "under_review", "product_name", "product_id", "tool_name", "project_name", "kev_listed",
                    "epss_score"):
            self.assertIn(key, first)
        # with_source=True (every other caller) still loads whole rows
        with sql_counter.statements(self.db.engine, kinds=("select",)) as full_seen:
            full_rows, _ = service.get_all_findings(active_only=True, page=1, per_page=20, with_source=True)
        self.assertTrue(any("n_finding.id IN" in s and "n_finding.description" in s for s in full_seen))
        self.assertEqual([r["id"] for r in full_rows], [r["id"] for r in rows])


if __name__ == "__main__":
    unittest.main()
