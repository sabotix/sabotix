"""Lifecycle 23 — deleting a product has to finish.

The ORM cascade was correct and unusable: `cascade='all, delete-orphan'` emits
one DELETE per row, so a product with 17.376 findings (product 120 on the dev
database, 2026-09-11) needs tens of thousands of statements inside one request
and never gets there before the worker gives up. The delete reported no error;
it simply never happened, which is what the user saw.

So the interesting assertion in this file is not "the rows are gone" — the old
code managed that for small products too. It is **how many statements it takes**,
and that the number does not grow with the data. `_count_statements` counts real
DML against the engine, and the size-independence test runs the same delete
against two products an order of magnitude apart.

The second half is about completeness. A bulk delete has to name every table
itself, so a model that gains a new reference into the hierarchy silently stops
being cleaned up — the exact defect class the service module was written for.
`test_every_reference_into_the_hierarchy_is_accounted_for` walks the mapper
metadata instead of trusting a human to remember.

Isolated SQLite, no outbound I/O. Foreign keys are not enforced here, so the
ordering half of the contract is proven in test_lifecycle_23_postgresql.py.
"""
import os
import re
import sys
import unittest
from contextlib import contextmanager
from datetime import date, datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_DML = re.compile(r'^\s*(INSERT|UPDATE|DELETE)\s', re.IGNORECASE)

from tests import pg_support
from tests import sql_counter


class BulkCascadeDeleteTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db, User
        from models.native import NativeAppUser, NativeProduct, NativeScanTool
        self.db = _db

        self.admin = User(id="l23-admin", name="Admin", email="admin@l23.test")
        self.admin.role = "admin"
        self.db.session.add(self.admin)
        self.native_admin = NativeAppUser(email=self.admin.email, first_name="A",
                                          last_name="", username=self.admin.id)
        self.db.session.add(self.native_admin)
        self.product_type = NativeProduct(name="L23 Portfolio")
        self.db.session.add(self.product_type)
        self.tool = NativeScanTool(name="Trivy Scan")
        self.db.session.add(self.tool)
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ----------------------------------------------------------

    def _product(self, name, findings=1, notes_per_finding=0):
        """A product with a full hierarchy under it."""
        from models.native import (NativeEngagement, NativeEnvironment,
                                   NativeFinding, NativeNote, NativeProject,
                                   NativeTest)
        prod = NativeProject(name=name, prod_type_id=self.product_type.id)
        self.db.session.add(prod); self.db.session.flush()
        eng = NativeEngagement(name=f"{name}-eng", product_id=prod.id)
        self.db.session.add(eng); self.db.session.flush()
        env = NativeEnvironment(name="dev", project_id=eng.id, product_id=prod.id)
        self.db.session.add(env); self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id,
                          scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        for i in range(findings):
            f = NativeFinding(test_id=test.id, title=f"{name}-f{i}", severity="High",
                              date=date.today(), active=True)
            self.db.session.add(f); self.db.session.flush()
            for n in range(notes_per_finding):
                self.db.session.add(NativeNote(finding_id=f.id, entry=f"note {n}",
                                               author_id=self.native_admin.id))
        self.db.session.commit()
        return prod, env, test

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    @contextmanager
    def _count_statements(self):
        """Every row of INSERT/UPDATE/DELETE the engine is asked to perform.

        Counting *statements* is not enough and the first version of this file
        got it wrong: SQLAlchemy collapses the ORM cascade's per-row DELETEs
        into one `executemany`, so 60 individual deletes arrive as a single
        statement carrying 60 parameter sets and a per-row cascade looks free.
        Each parameter set is counted separately, which is what actually grows
        with the data — and what the ORM has to build a loaded object for first.
        """
        with sql_counter.statements(self.db.engine, where=lambda s, p: bool(_DML.match(s)),
                                    expand_executemany=True) as counted:
            yield counted

    # -- the actual complaint ---------------------------------------------

    def test_the_statement_count_does_not_grow_with_the_findings(self):
        """The bug was O(rows) statements. A product ten times the size must
        not cost ten times the statements — that is the whole fix."""
        from services.finding_deletion_service import delete_product

        small, _, _ = self._product("small", findings=3)
        large, _, _ = self._product("large", findings=60)
        small_id, large_id = small.id, large.id

        with self._count_statements() as small_stmts:
            delete_product(self.db.session, small_id)
            self.db.session.commit()
        with self._count_statements() as large_stmts:
            delete_product(self.db.session, large_id)
            self.db.session.commit()

        self.assertEqual(
            len(small_stmts), len(large_stmts),
            "20x the findings must cost the same number of statements; got "
            f"{len(small_stmts)} for 3 findings and {len(large_stmts)} for 60")

    def test_a_large_product_is_deleted_in_a_bounded_number_of_statements(self):
        """A concrete ceiling, so a future change that quietly reintroduces
        per-row deletes fails here rather than in production."""
        from services.finding_deletion_service import delete_product

        prod, _, _ = self._product("bulky", findings=50, notes_per_finding=3)
        prod_id = prod.id

        with self._count_statements() as stmts:
            delete_product(self.db.session, prod_id)
            self.db.session.commit()

        # One statement per dependent table, whatever the row count; per-row deletes would need 200+. Each table
        # the plan learns (PARSE-08's n_scanner_suppression was the 60th) adds one, so the ceiling has headroom.
        # 0.8.23 measured 80: SCANCFG-01's scan_definition (detached from the environment, then deleted with the
        # project) and scan_definition_revision, and CIH-01's n_upload_rejection (environment and project detached).
        self.assertLess(
            len(stmts), 90,
            f"200 rows should not need {len(stmts)} statements:\n"
            + "\n".join(s.split("\n")[0] for s in stmts))

    def test_the_whole_subtree_is_actually_gone(self):
        from models.native import (NativeEngagement, NativeEnvironment,
                                   NativeFinding, NativeNote, NativeProject,
                                   NativeTest)
        from services.finding_deletion_service import delete_product

        prod, env, test = self._product("thorough", findings=5, notes_per_finding=2)
        prod_id = prod.id

        delete_product(self.db.session, prod_id)
        self.db.session.commit()

        self.assertIsNone(self.db.session.get(NativeProject, prod_id))
        for model in (NativeEngagement, NativeEnvironment, NativeTest,
                      NativeFinding, NativeNote):
            self.assertEqual(self.db.session.query(model).count(), 0,
                             f"{model.__tablename__} rows survived the delete")

    def test_a_second_product_is_untouched(self):
        from models.native import NativeFinding, NativeProject
        from services.finding_deletion_service import delete_product

        doomed, _, _ = self._product("doomed", findings=4)
        keeper, _, _ = self._product("keeper", findings=6)
        doomed_id, keeper_id = doomed.id, keeper.id

        delete_product(self.db.session, doomed_id)
        self.db.session.commit()

        self.assertIsNone(self.db.session.get(NativeProject, doomed_id))
        self.assertIsNotNone(self.db.session.get(NativeProject, keeper_id))
        self.assertEqual(self.db.session.query(NativeFinding).count(), 6)

    # -- the references the ORM cascade never reached ----------------------

    def test_rows_that_name_the_product_by_plain_integer_are_cleared(self):
        """`product_snapshot` alone held 109 rows for the product the user could
        not delete. Nothing has ever cleaned these up, and the ids get reused."""
        from datetime import date
        from models.dashboard import ProductSnapshot, ProductSnapshotWeeklyRollup
        from models.native import NativeProjectPrioritizationEngine
        from services.finding_deletion_service import delete_product

        prod, _, _ = self._product("orphan-maker", findings=1)
        prod_id = prod.id
        self.db.session.add(ProductSnapshot(product_id=prod_id, name=prod.name))
        # PERF-2c: the closed-week rollup is derived from the snapshot rows and goes with them.
        self.db.session.add(ProductSnapshotWeeklyRollup(
            product_id=prod_id, week_start=date(2026, 9, 7), active_sum=3, active_count=1, samples=[]))
        self.db.session.add(NativeProjectPrioritizationEngine(product_id=prod_id, engine_id=1))
        self.db.session.commit()

        delete_product(self.db.session, prod_id)
        self.db.session.commit()

        self.assertEqual(
            self.db.session.query(ProductSnapshot).filter_by(product_id=prod_id).count(), 0)
        self.assertEqual(
            self.db.session.query(ProductSnapshotWeeklyRollup).filter_by(product_id=prod_id).count(), 0)
        self.assertEqual(
            self.db.session.query(NativeProjectPrioritizationEngine)
            .filter_by(product_id=prod_id).count(), 0)

    def test_a_product_scoped_registry_route_goes_with_the_product(self):
        """Nulling `project_id` instead would promote a product-scoped route to
        a global one — a wider scope than anyone configured."""
        from models.native import NativePackageRegistry, NativePackageRegistryRoute
        from services.finding_deletion_service import delete_product

        prod, _, _ = self._product("routed", findings=1)
        prod_id = prod.id
        registry = NativePackageRegistry(name="internal", ecosystem="pypi",
                                         protocol="pypi_simple",
                                         base_url="https://example.invalid")
        self.db.session.add(registry); self.db.session.flush()
        self.db.session.add(NativePackageRegistryRoute(
            name="r", registry_id=registry.id, project_id=prod_id,
            ecosystem="pypi", match_type="exact", pattern="acme"))
        self.db.session.commit()

        delete_product(self.db.session, prod_id)
        self.db.session.commit()

        self.assertEqual(self.db.session.query(NativePackageRegistryRoute).count(), 0)

    def test_a_review_case_for_another_product_only_loses_its_pointer(self):
        """`n_review_case.product_id` is denormalised beside the real finding
        link. A case belonging to someone else's finding must survive."""
        from models.native import NativeReviewCase
        from services.finding_deletion_service import delete_product

        doomed, _, _ = self._product("doomed-rc", findings=1)
        keeper, _, keeper_test = self._product("keeper-rc", findings=1)
        doomed_id = doomed.id

        from models.native import NativeFinding
        other = (self.db.session.query(NativeFinding)
                 .filter(NativeFinding.test_id == keeper_test.id).first())
        case = NativeReviewCase(finding_id=other.id, product_id=doomed_id,
                                case_type="ai_abstained", case_key=f"k-{other.id}",
                                reason="", status="open", created_at=datetime.now())
        self.db.session.add(case); self.db.session.commit()
        case_id = case.id

        delete_product(self.db.session, doomed_id)
        self.db.session.commit()

        survivor = self.db.session.get(NativeReviewCase, case_id)
        self.assertIsNotNone(survivor, "a case for another product's finding was destroyed")
        self.assertIsNone(survivor.product_id)

    def test_a_retro_run_keeps_its_history_of_a_deleted_finding(self):
        """RETRO-01: `retro_run_item.finding_id` has no foreign key on purpose, and `_COVERED_REFERENCES` lists it as
        kept. A plan that cleared it "to be thorough" would erase what a run did to findings that are gone."""
        from models.native import NativeFinding
        from models.retro import RetroRun, RetroRunItem
        from services.finding_deletion_service import delete_product

        prod, _, test = self._product("retro-history", findings=2)
        prod_id = prod.id
        finding_ids = sorted(fid for (fid,) in self.db.session.query(NativeFinding.id)
                             .filter(NativeFinding.test_id == test.id))
        run = RetroRun(kind="fake_close", settings_fingerprint="0" * 64)
        self.db.session.add(run); self.db.session.flush()
        self.db.session.add_all([RetroRunItem(run_id=run.id, finding_id=fid, state="applied")
                                 for fid in finding_ids])
        self.db.session.commit()
        run_id = run.id

        result = delete_product(self.db.session, prod_id)
        self.db.session.commit()

        self.assertEqual(self.db.session.query(NativeFinding).count(), 0)
        kept = sorted(fid for (fid,) in self.db.session.query(RetroRunItem.finding_id).filter_by(run_id=run_id))
        self.assertEqual(kept, finding_ids)
        self.assertNotIn("retro_run_item", result.rows_deleted)

    def test_environment_delete_takes_its_own_subtree_only(self):
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        from services.finding_deletion_service import delete_environments

        prod, env, test = self._product("env-scope", findings=3)
        other_env = NativeEnvironment(name="prod", product_id=prod.id)
        self.db.session.add(other_env); self.db.session.flush()
        other_test = NativeTest(environment_id=other_env.id, scan_tool_id=self.tool.id,
                                scan_date=date.today())
        self.db.session.add(other_test); self.db.session.flush()
        self.db.session.add(NativeFinding(test_id=other_test.id, title="keep",
                                          severity="Low", date=date.today(), active=True))
        self.db.session.commit()
        env_id, other_env_id = env.id, other_env.id

        delete_environments(self.db.session, [env_id])
        self.db.session.commit()

        self.assertIsNone(self.db.session.get(NativeEnvironment, env_id))
        self.assertIsNotNone(self.db.session.get(NativeEnvironment, other_env_id))
        self.assertEqual(self.db.session.query(NativeFinding).count(), 1)

    def test_scan_reports_go_with_their_environment_and_product(self):
        """RPT-01: `n_scan_report` names its environment and project with plain foreign keys (no ON DELETE); a
        delete that left the reports behind would fail on PostgreSQL."""
        from models.native import NativeEnvironment, NativeScanReport
        from services.finding_deletion_service import delete_environments, delete_product

        prod, env, test = self._product("rpt-scope", findings=1)
        other_env = NativeEnvironment(name="prod", product_id=prod.id)
        self.db.session.add(other_env); self.db.session.flush()
        for target in (env, other_env):
            self.db.session.add(NativeScanReport(report_no=f"RPT-L23-{target.id}", environment_id=target.id,
                                                 project_id=prod.id))
        self.db.session.commit()
        env_id, other_env_id, prod_id = env.id, other_env.id, prod.id

        delete_environments(self.db.session, [env_id])
        self.db.session.commit()
        self.assertEqual([r.environment_id for r in self.db.session.query(NativeScanReport)], [other_env_id])

        delete_product(self.db.session, prod_id)
        self.db.session.commit()
        self.assertEqual(self.db.session.query(NativeScanReport).count(), 0)

    def test_portfolio_reports_go_with_their_portfolio_and_project_reports_with_their_project(self):
        """RPT-08: a portfolio report names its portfolio (`product_type_id`, a plain foreign key, project and
        environment NULL); `delete_portfolio_reports` removes it, and nothing else. A project report has a project and
        no environment and goes with the project. A portfolio report that covered a deleted project stays."""
        from sqlalchemy.exc import IntegrityError
        from models.native import NativeProduct, NativeScanReport
        from services.finding_deletion_service import delete_portfolio_reports, delete_product

        prod, env, test = self._product("rpt8-scope", findings=1)
        other_type = NativeProduct(name="L23 Other Portfolio")
        self.db.session.add(other_type); self.db.session.flush()
        add = lambda no, **fields: self.db.session.add(NativeScanReport(report_no=no, **fields))  # noqa: E731
        add("RPT8-L23-PORTFOLIO", kind="portfolio", product_type_id=self.product_type.id)
        add("RPT8-L23-OTHER", kind="portfolio", product_type_id=other_type.id)
        add("RPT8-L23-PROJECT", kind="project", project_id=prod.id)
        add("RPT8-L23-ENV", environment_id=env.id, project_id=prod.id)
        self.db.session.commit()
        type_id, other_id, prod_id = self.product_type.id, other_type.id, prod.id

        delete_product(self.db.session, prod_id)
        self.db.session.commit()
        self.assertEqual(sorted(r.report_no for r in self.db.session.query(NativeScanReport)),
                         ["RPT8-L23-OTHER", "RPT8-L23-PORTFOLIO"])

        # The foreign key is plain: the portfolio cannot be deleted from under its reports.
        delete_type = self.db.text("DELETE FROM n_product_type WHERE id = :id")
        with self.assertRaises(IntegrityError):
            self.db.session.execute(delete_type, {"id": type_id})
        self.db.session.rollback()

        result = delete_portfolio_reports(self.db.session, type_id)
        self.db.session.commit()
        self.assertEqual(result.rows_deleted.get("n_scan_report"), 1)
        remaining = self.db.session.query(NativeScanReport).all()
        self.assertEqual([(r.report_no, r.product_type_id) for r in remaining], [("RPT8-L23-OTHER", other_id)])
        self.db.session.execute(delete_type, {"id": type_id})      # nothing else holds the portfolio now
        self.db.session.commit()

    # -- drift protection --------------------------------------------------

    def test_every_reference_into_the_hierarchy_is_accounted_for(self):
        """A bulk delete names its tables by hand, so a new model pointing into
        the hierarchy stops being cleaned up without anything complaining. This
        walks the metadata so that silence becomes a failure."""
        from models import db
        from services.finding_deletion_service import _COVERED_REFERENCES

        deletable = {'n_finding', 'n_test', 'n_environment', 'n_project',
                     'n_product', 'n_test_import'}
        # The parents themselves are removed by the plan, not cleared by it.
        roots = {('n_finding', 'id'), ('n_test', 'id'), ('n_environment', 'id'),
                 ('n_project', 'id'), ('n_product', 'id'), ('n_test_import', 'id')}

        found = set()
        for table in db.metadata.sorted_tables:
            for fk in table.foreign_keys:
                if fk.column.table.name in deletable:
                    found.add((table.name, fk.parent.name))
            for col in table.columns:
                if col.foreign_keys:
                    continue
                if col.name in ('finding_id', 'test_id', 'environment_id',
                                'product_id', 'project_id', 'test_import_id'):
                    found.add((table.name, col.name))

        missing = found - _COVERED_REFERENCES - roots
        self.assertEqual(
            missing, set(),
            "these references into the deletable hierarchy are not cleared by "
            "services/finding_deletion_service.py — add them to the delete plan "
            "and to _COVERED_REFERENCES, or, when the reference is meant to outlive the row "
            f"(a run's history), to _COVERED_REFERENCES alone with its reason: {sorted(missing)}")

    def test_the_coverage_list_has_no_entries_for_tables_that_are_gone(self):
        """The other direction: a stale entry hides a table that no longer
        exists and makes the guard above weaker than it looks."""
        from models import db
        from services.finding_deletion_service import _COVERED_REFERENCES

        known = {t.name: {c.name for c in t.columns} for t in db.metadata.sorted_tables}
        stale = {(table, column) for table, column in _COVERED_REFERENCES
                 if table not in known or column not in known[table]}
        self.assertEqual(stale, set(), f"_COVERED_REFERENCES names rows that do not exist: {sorted(stale)}")


if __name__ == "__main__":
    unittest.main()
