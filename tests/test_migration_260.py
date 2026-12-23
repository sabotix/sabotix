"""ISSUE-AUTOBIND-01 part C: migration 260, `260_issue_tracker_binding_scope` (plan §5.1).

- From the old shape (no `scope_type` / `product_type_id`, `project_id` NOT NULL, no check, no indexes) it adds the two
  columns, drops the NOT NULL, adds the check and the two partial unique indexes; the rows that were there are untouched
  (same id, Project, connection and target, `scope_type` filled by the default) and nothing is backfilled.
- A second run, and a run on a table built from the model, take no lock and run no statement but catalogue reads.
- A check left `NOT VALID` by an interrupted run is validated, nothing else is touched.
- The check refuses a row of two scopes, a row of none, an unknown scope and an installation row with a subject; the
  indexes allow one Product default per Product and one installation default.
- It fails closed: a lock held on the table past the 5 s lock timeout raises and leaves the shape as it was, and the next
  run after the lock is gone finishes the job.
- The migration is in the runner's list under its number.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from sqlalchemy import text  # noqa: E402
from sqlalchemy.exc import IntegrityError, OperationalError  # noqa: E402

from tests import sql_counter  # noqa: E402
from tests.intg05_support import BindingCase  # noqa: E402

CHECK = 'ck_issue_tracker_binding_scope'
INDEXES = ('uq_issue_tracker_binding_product', 'uq_issue_tracker_binding_installation')

OLD_SHAPE = (
    f'ALTER TABLE n_issue_tracker_binding DROP CONSTRAINT IF EXISTS {CHECK}',
    'DROP INDEX IF EXISTS uq_issue_tracker_binding_product',
    'DROP INDEX IF EXISTS uq_issue_tracker_binding_installation',
    'ALTER TABLE n_issue_tracker_binding DROP COLUMN IF EXISTS scope_type',
    'ALTER TABLE n_issue_tracker_binding DROP COLUMN IF EXISTS product_type_id',
    'ALTER TABLE n_issue_tracker_binding ALTER COLUMN project_id SET NOT NULL',
)


class Migration260Test(BindingCase):

    def migrate(self):
        from services import migration_service
        return migration_service._migrate_260_issue_tracker_binding_scope(self.app)

    def make_old_shape(self):
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            for statement in OLD_SHAPE:
                conn.execute(text(statement))

    def shape(self):
        """(columns {name: not null}, check validated or None, the two indexes present) as the catalogue says."""
        self.db.session.remove()
        with self.db.engine.connect() as conn:
            columns = {row[0]: row[1] for row in conn.execute(text(
                "SELECT attname, attnotnull FROM pg_attribute WHERE attrelid = to_regclass('n_issue_tracker_binding') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            check = conn.execute(text(
                "SELECT convalidated FROM pg_constraint WHERE conrelid = to_regclass('n_issue_tracker_binding') "
                "AND conname = :name"), {'name': CHECK}).scalar()
            indexes = {row[0] for row in conn.execute(text(
                "SELECT c.relname FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
                "WHERE i.indrelid = to_regclass('n_issue_tracker_binding')")).all()}
        return columns, check, indexes

    def rows(self):
        self.db.session.remove()
        with self.db.engine.connect() as conn:
            return [tuple(row) for row in conn.execute(text(
                'SELECT id, project_id, connection_id, target_ref, enabled FROM n_issue_tracker_binding '
                'ORDER BY id')).all()]

    def test_the_model_builds_the_new_shape(self):
        columns, check, indexes = self.shape()
        self.assertIn('scope_type', columns)
        self.assertTrue(columns['scope_type'])
        self.assertIn('product_type_id', columns)
        self.assertFalse(columns['project_id'], 'project_id is nullable')
        self.assertTrue(check)
        self.assertTrue(set(INDEXES) <= indexes)

    def test_from_the_old_shape_and_again(self):
        self.bind('grp/app')
        before = self.rows()
        self.make_old_shape()
        columns, check, indexes = self.shape()
        self.assertNotIn('scope_type', columns)
        self.assertTrue(columns['project_id'])
        self.assertIsNone(check)
        self.assertFalse(set(INDEXES) & indexes)

        self.assertTrue(self.migrate())
        columns, check, indexes = self.shape()
        self.assertEqual((columns['scope_type'], 'product_type_id' in columns, columns['project_id']),
                         (True, True, False))
        self.assertTrue(check, 'the check is validated')
        self.assertTrue(set(INDEXES) <= indexes)
        self.assertEqual(self.rows(), before, 'the rows that were there are untouched')
        with self.db.engine.connect() as conn:
            scopes = conn.execute(text('SELECT scope_type, product_type_id FROM n_issue_tracker_binding')).all()
        self.assertEqual([tuple(row) for row in scopes], [('project', None)], 'nothing backfilled')

        self.assertFalse(self.migrate(), 'a second run changes nothing')

    def test_a_re_run_runs_no_statement_but_catalogue_reads(self):
        for label in ('built from the model', 'after a run'):
            with self.subTest(label):
                with sql_counter.statements(self.db.engine) as seen:
                    self.assertFalse(self.migrate())
                changing = [s for s in seen if not s.lstrip().lower().startswith(('select', 'show', 'begin', 'commit',
                                                                                     'rollback'))]
                self.assertEqual(changing, [], 'only reads, no SET, no ALTER, no CREATE')
            self.make_old_shape()
            self.assertTrue(self.migrate())

    def test_a_check_left_not_valid_is_only_validated(self):
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text(f'ALTER TABLE n_issue_tracker_binding DROP CONSTRAINT {CHECK}'))
            conn.execute(text(
                f"ALTER TABLE n_issue_tracker_binding ADD CONSTRAINT {CHECK} CHECK (scope_type = 'project') NOT VALID"))
        self.assertFalse(self.shape()[1])
        self.assertTrue(self.migrate())
        self.assertTrue(self.shape()[1])

    def insert(self, scope_type, project_id=None, product_type_id=None, target='x/y'):
        with self.db.engine.begin() as conn:
            conn.execute(text(
                'INSERT INTO n_issue_tracker_binding (scope_type, project_id, product_type_id, connection_id, '
                'target_ref, enabled, confidential, created_at, updated_at) VALUES (:s, :p, :t, :c, :r, true, true, '
                'now(), now())'),
                {'s': scope_type, 'p': project_id, 't': product_type_id, 'c': self.connection.id, 'r': target})

    def portfolio_id(self):
        from models.native import NativeProject
        return self.db.session.get(NativeProject, self.project_id).prod_type_id

    def test_the_check_refuses_two_scopes_none_and_an_unknown_one(self):
        portfolio = self.portfolio_id()
        cases = {
            'a project row without a Project': ('project', None, None),
            'a project row with a Product': ('project', self.project_id, portfolio),
            'a product row without a Product': ('product', None, None),
            'a product row with a Project': ('product', self.project_id, portfolio),
            'an installation row with a Project': ('installation', self.project_id, None),
            'an installation row with a Product': ('installation', None, portfolio),
            'an unknown scope': ('bogus', None, None),
        }
        for label, (scope, project_id, product_type_id) in cases.items():
            with self.subTest(label), self.assertRaises(IntegrityError):
                self.insert(scope, project_id, product_type_id)
        self.assertEqual(self.rows(), [])
        self.insert('project', self.project_id)
        self.insert('product', None, portfolio)
        self.insert('installation')
        self.assertEqual(len(self.rows()), 3)

    def test_one_default_per_product_and_one_for_the_installation(self):
        from models.native import NativeProduct
        portfolio = self.portfolio_id()
        other = NativeProduct(name='other portfolio')
        self.db.session.add(other)
        self.db.session.commit()
        self.insert('installation', target='a/one')
        with self.assertRaises(IntegrityError):
            self.insert('installation', target='a/two')
        self.insert('product', None, portfolio, 'p/one')
        with self.assertRaises(IntegrityError):
            self.insert('product', None, portfolio, 'p/two')
        self.insert('product', None, other.id, 'p/other')
        self.insert('project', self.project_id, None, 'own/one')
        with self.assertRaises(IntegrityError):
            self.insert('project', self.project_id, None, 'own/two')       # the old UNIQUE on project_id stays
        self.assertEqual(len(self.rows()), 4)

    def test_a_product_default_goes_with_its_product(self):
        from models.native import NativeProduct
        other = NativeProduct(name='short lived')
        self.db.session.add(other)
        self.db.session.commit()
        self.insert('product', None, other.id)
        self.assertEqual(len(self.rows()), 1)
        self.db.session.delete(self.db.session.get(NativeProduct, other.id))
        self.db.session.commit()
        self.assertEqual(self.rows(), [], 'ON DELETE CASCADE')

    def test_it_fails_closed_on_a_lock_and_finishes_when_the_lock_is_gone(self):
        self.make_old_shape()
        holder = self.db.engine.connect()
        transaction = holder.begin()
        try:
            holder.execute(text('LOCK TABLE n_issue_tracker_binding IN ACCESS EXCLUSIVE MODE'))
            with self.assertRaises(OperationalError):
                self.migrate()
        finally:
            transaction.rollback()
            holder.close()
        columns, check, indexes = self.shape()
        self.assertNotIn('scope_type', columns, 'nothing was half done')
        self.assertIsNone(check)
        self.assertTrue(self.migrate())
        self.assertTrue(set(INDEXES) <= self.shape()[2])

    def test_it_is_in_the_runner_s_list(self):
        from services import migration_service
        names = [name for name, _function in migration_service._migration_list()]
        self.assertIn('260_issue_tracker_binding_scope', names)
        self.assertEqual(len([n for n in names if n.startswith('260_')]), 1)


if __name__ == '__main__':
    unittest.main()
