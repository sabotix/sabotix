"""Lifecycle 24 — the delete has to be able to *look up* what it deletes.

lifecycle-23 cut a product delete from tens of thousands of statements to
forty-one, and on the dev database it still did not finish. The cost had moved:
every foreign key into this hierarchy is `ON DELETE NO ACTION`, so for each
deleted parent row PostgreSQL proves that nothing references it. When the
referencing column carries no index of its own, that proof is a sequential scan
of the child table — per deleted row, not per statement.

Six such columns existed on 2026-09-11. Deleting product 120 (17.376 findings)
therefore scanned `n_note` (78k rows) and `n_finding` (119k rows) end to end
roughly 17.000 times each. The request never returned; the transaction stayed
open holding locks, and every later attempt queued behind it on
`Lock: transactionid`, which is why retrying made it worse rather than better.

This file does not measure time — a timing assertion on SQLite, which enforces
no foreign keys and plans nothing like PostgreSQL, would prove nothing. It
asserts the structural property that the timing depends on: **every foreign key
pointing into the deletable hierarchy is the leading column of some index.** A
model that gains a new one without an index fails here, before it reaches a
database large enough to matter.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

#: The tables a product delete removes rows from. A foreign key pointing at any
#: of these is checked, row by row, when that parent row goes.
_DELETED_PARENTS = frozenset({
    'n_finding', 'n_test', 'n_test_import', 'n_environment',
    'n_project', 'n_product',
})

from tests import pg_support


class ForeignKeyIndexTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"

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

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _leading_indexed_columns(inspector, table):
        """Columns a lookup can start from: the first column of any index, of
        the primary key, or of a unique constraint. A composite index whose
        *second* column is the foreign key does not serve this check — which is
        exactly how `n_risk_acceptance_finding.finding_id` stayed uncovered
        while being part of the primary key.
        """
        leading = set()
        pk = inspector.get_pk_constraint(table).get('constrained_columns') or []
        if pk:
            leading.add(pk[0])
        for index in inspector.get_indexes(table):
            columns = [c for c in index.get('column_names') or [] if c]
            if columns:
                leading.add(columns[0])
        for unique in inspector.get_unique_constraints(table):
            columns = unique.get('column_names') or []
            if columns:
                leading.add(columns[0])
        return leading

    def _uncovered_foreign_keys(self):
        """Asked of the built database rather than the model metadata: several
        of these indexes are created by migrations in raw SQL and never appear
        in `db.metadata`, and it is the database PostgreSQL plans against."""
        from sqlalchemy import inspect

        inspector = inspect(self.db.engine)
        uncovered = []
        for table in inspector.get_table_names():
            leading = self._leading_indexed_columns(inspector, table)
            for fk in inspector.get_foreign_keys(table):
                if fk.get('referred_table') not in _DELETED_PARENTS:
                    continue
                columns = fk.get('constrained_columns') or []
                if columns and columns[0] not in leading:
                    uncovered.append((table, columns[0]))
        return sorted(set(uncovered))

    # -- tests -------------------------------------------------------------

    def test_every_foreign_key_into_the_deletable_hierarchy_can_be_looked_up(self):
        """The drift guard. A new model referencing a finding, test, import,
        environment or product without indexing the column reintroduces the
        per-row sequential scan that made the delete unusable — and it will not
        show up in any functional test, only in production timing."""
        uncovered = self._uncovered_foreign_keys()
        self.assertEqual(
            uncovered, [],
            "These foreign keys point into the deletable hierarchy but cannot be "
            "looked up by that column, so deleting a parent row costs one full "
            "scan of the child table per row: "
            + ", ".join(f"{t}.{c}" for t, c in uncovered)
            + ". Add index=True (or a db.Index in __table_args__) and extend "
              "migration 094's _MIGRATION_094_INDEXES.")

    def test_the_six_indexes_migration_094_was_written_for_exist(self):
        """The specific columns measured as unindexed on the dev database on
        2026-09-11, named so a later refactor cannot quietly drop one and still
        satisfy the general check above through some unrelated index."""
        from sqlalchemy import inspect

        from services.migration_service import _MIGRATION_094_INDEXES

        inspector = inspect(self.db.engine)
        for table, column, index_name in _MIGRATION_094_INDEXES:
            with self.subTest(index=index_name):
                self.assertTrue(inspector.has_table(table), f"{table} is missing")
                indexes = {idx['name']: idx['column_names']
                           for idx in inspector.get_indexes(table)}
                self.assertIn(index_name, indexes,
                              f"{index_name} was not created on {table}")
                self.assertEqual(indexes[index_name][0], column,
                                 f"{index_name} does not lead with {column}")

    def test_running_migration_094_again_changes_nothing(self):
        """It runs against databases where the indexes were created by hand
        (the dev cluster, 2026-09-11, under CREATE INDEX CONCURRENTLY while the
        application was serving) and against fresh ones built by create_all,
        which already carry them from the models. Both have to be no-ops."""
        from sqlalchemy import inspect

        from services.migration_service import _migrate_094_index_unindexed_foreign_keys

        def index_names():
            inspector = inspect(self.db.engine)
            return {t: sorted(i['name'] for i in inspector.get_indexes(t))
                    for t in inspector.get_table_names()}

        before = index_names()
        _migrate_094_index_unindexed_foreign_keys(self.app)
        _migrate_094_index_unindexed_foreign_keys(self.app)
        self.assertEqual(index_names(), before)


if __name__ == '__main__':
    unittest.main()
