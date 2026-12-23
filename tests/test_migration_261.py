"""ISSUE-AUTOBIND-01 part D: migration 261, `261_issue_target_approval` (plan section 6.1).

- A table built from the model (`create_all()`, or the boot's migrations) has the columns, the unique index on
  `(connection_id, lower(target_ref))`, the foreign key to the connection ON DELETE CASCADE and the one to
  `dashboard_user` ON DELETE SET NULL; nothing is written to it (no backfill: the list starts empty).
- From a missing table the migration creates it from the model; a second run, and a run on a table built from the
  model, run no statement but catalogue reads and take no lock.
- A table that exists without its unique index only gets the index.
- The index refuses the same target in another letter case on one connection and allows it on another connection.
- Deleting a connection takes its entries with it; deleting the person who approved one keeps the entry.
- It fails closed: a lock held on a table it references past the 5 s lock timeout raises and leaves the table missing,
  and the next run after the lock is gone creates it.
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

TABLE = 'n_issue_target_approval'
INDEX = 'uq_issue_target_approval_ref'


class Migration261Test(BindingCase):

    def migrate(self):
        from services import migration_service
        return migration_service._migrate_261_issue_target_approval(self.app)

    def drop_table(self):
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text(f'DROP TABLE {TABLE}'))

    def shape(self):
        """(columns {name: not null}, index names, {foreign key column: delete action}) as the catalogue says; None when
        the table is missing."""
        self.db.session.remove()
        with self.db.engine.connect() as conn:
            if conn.execute(text('SELECT to_regclass(:t)'), {'t': TABLE}).scalar() is None:
                return None
            columns = {row[0]: row[1] for row in conn.execute(text(
                "SELECT attname, attnotnull FROM pg_attribute WHERE attrelid = to_regclass(:t) "
                "AND attnum > 0 AND NOT attisdropped"), {'t': TABLE}).all()}
            indexes = {row[0] for row in conn.execute(text(
                "SELECT c.relname FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
                "WHERE i.indrelid = to_regclass(:t)"), {'t': TABLE}).all()}
            keys = {row[0]: row[1] for row in conn.execute(text(
                "SELECT a.attname, c.confdeltype FROM pg_constraint c JOIN pg_attribute a ON a.attrelid = c.conrelid "
                "AND a.attnum = ANY (c.conkey) WHERE c.conrelid = to_regclass(:t) AND c.contype = 'f'"),
                {'t': TABLE}).all()}
        return columns, indexes, keys

    def count_rows(self):
        self.db.session.remove()
        with self.db.engine.connect() as conn:
            return conn.execute(text(f'SELECT count(*) FROM {TABLE}')).scalar()

    def insert(self, connection_id, ref, created_by=None):
        with self.db.engine.begin() as conn:
            conn.execute(text(
                f'INSERT INTO {TABLE} (connection_id, target_ref, created_by_id, created_at) '
                'VALUES (:c, :r, :u, now())'), {'c': connection_id, 'r': ref, 'u': created_by})

    def test_the_model_builds_the_table(self):
        columns, indexes, keys = self.shape()
        self.assertEqual({'id', 'connection_id', 'target_ref', 'target_name', 'note', 'created_by_id', 'created_at'},
                         set(columns))
        self.assertTrue(columns['connection_id'] and columns['target_ref'] and columns['created_at'])
        self.assertFalse(columns['target_name'] or columns['note'] or columns['created_by_id'])
        self.assertIn(INDEX, indexes)
        self.assertEqual(keys, {'connection_id': 'c', 'created_by_id': 'n'}, 'CASCADE and SET NULL')
        self.assertEqual(self.count_rows(), 0, 'the list starts empty: nothing is backfilled')

    def test_from_a_missing_table_and_again(self):
        self.drop_table()
        self.assertIsNone(self.shape())
        self.assertTrue(self.migrate())
        columns, indexes, keys = self.shape()
        self.assertIn(INDEX, indexes)
        self.assertEqual(keys, {'connection_id': 'c', 'created_by_id': 'n'})
        self.assertEqual(self.count_rows(), 0, 'nothing backfilled')
        self.assertFalse(self.migrate(), 'a second run changes nothing')

    def test_a_re_run_runs_no_statement_but_catalogue_reads(self):
        for label in ('built from the model', 'after a run'):
            with self.subTest(label):
                with sql_counter.statements(self.db.engine) as seen:
                    self.assertFalse(self.migrate())
                changing = [s for s in seen if not s.lstrip().lower().startswith(('select', 'show', 'begin', 'commit',
                                                                                     'rollback'))]
                self.assertEqual(changing, [], 'only reads: no SET, no CREATE')
            self.drop_table()
            self.assertTrue(self.migrate())

    def test_a_table_without_its_index_only_gets_the_index(self):
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text(f'DROP INDEX {INDEX}'))
        self.assertNotIn(INDEX, self.shape()[1])
        self.assertTrue(self.migrate())
        columns, indexes, keys = self.shape()
        self.assertIn(INDEX, indexes)
        self.assertEqual(keys, {'connection_id': 'c', 'created_by_id': 'n'}, 'the table was not rebuilt')
        self.assertFalse(self.migrate())

    def test_the_index_is_per_connection_and_blind_to_letter_case(self):
        other = self.make_connection(name='Other GitLab', host='gitlab.other.example')
        self.insert(self.connection.id, 'Grp/App')
        with self.assertRaises(IntegrityError):
            self.insert(self.connection.id, 'grp/app')
        self.insert(other.id, 'grp/app')
        self.insert(self.connection.id, 'grp/other')
        self.assertEqual(self.count_rows(), 3)

    def test_a_connection_takes_its_entries_and_a_person_does_not(self):
        from models import User
        other_id = self.make_connection(name='Other GitLab', host='gitlab.other.example').id
        connection_id = self.connection.id
        approver = User(id='m261-approver', name='Approver', email='m261-approver@example.com')
        approver.role = 'admin'
        self.db.session.add(approver)
        self.db.session.commit()
        self.insert(other_id, 'a/one', created_by='m261-approver')
        self.insert(connection_id, 'a/two', created_by='m261-approver')
        self.db.session.delete(self.db.session.get(User, 'm261-approver'))
        self.db.session.commit()
        self.db.session.remove()
        with self.db.engine.connect() as conn:
            rows = [tuple(r) for r in conn.execute(text(f'SELECT target_ref, created_by_id FROM {TABLE} '
                                                         'ORDER BY target_ref')).all()]
        self.assertEqual(rows, [('a/one', None), ('a/two', None)], 'the entries stay, the approver is forgotten')
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM n_integration_connection WHERE id = :id'), {'id': other_id})
        self.assertEqual(self.count_rows(), 1, 'the deleted connection took its entry')

    def test_it_fails_closed_on_a_lock_and_finishes_when_the_lock_is_gone(self):
        self.drop_table()
        holder = self.db.engine.connect()
        transaction = holder.begin()
        try:
            holder.execute(text('LOCK TABLE n_integration_connection IN ACCESS EXCLUSIVE MODE'))
            with self.assertRaises(OperationalError):
                self.migrate()
        finally:
            transaction.rollback()
            holder.close()
        self.assertIsNone(self.shape(), 'nothing was half done')
        self.assertTrue(self.migrate())
        self.assertIn(INDEX, self.shape()[1])

    def test_it_is_in_the_runner_s_list(self):
        from services import migration_service
        names = [name for name, _function in migration_service._migration_list()]
        self.assertIn('261_issue_target_approval', names)
        self.assertEqual(len([n for n in names if n.startswith('261_')]), 1)


if __name__ == '__main__':
    unittest.main()
