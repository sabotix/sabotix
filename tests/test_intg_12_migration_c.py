"""Migration 229 (INTG-12 part C): the SCA group tables and `issue_link.group_id`.

Recorded once, after 228; from the state a database of the previous release has (no group tables, no `group_id`,
`finding_id` NOT NULL) it adds the tables, the column, the foreign key, the CHECK (NOT VALID, then VALIDATE) and the
partial unique index, makes `finding_id` nullable, and leaves the existing rows exactly as they were; it finishes a
CHECK an interrupted run left NOT VALID; it runs again without a change and, done, takes no lock behind a reader.
"""
import threading
import unittest

from sqlalchemy import text

from tests import pg_support

NAME = '229_issue_groups_and_issue_link_group_id'
TABLES = ('n_issue_group', 'n_issue_group_member')
CHECK = 'ck_issue_link_finding_or_group'
FK = 'fk_issue_link_group'
INDEX = 'uq_issue_link_group'


class Migration229Test(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True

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
        from services.migration_service import _migrate_229_issue_groups_and_issue_link_group_id
        self.migrate = _migrate_229_issue_groups_and_issue_link_group_id

    def state(self):
        """What the migration is about, read from the catalog."""
        self.db.session.rollback()
        with self.db.engine.connect() as connection:
            tables = {t for t in TABLES if connection.execute(text('SELECT to_regclass(:t)'), {'t': t}).scalar()}
            columns = {row[0]: row[1] for row in connection.execute(text(
                "SELECT attname, attnotnull FROM pg_attribute WHERE attrelid = to_regclass('issue_link') "
                "AND attname IN ('finding_id', 'group_id') AND attnum > 0 AND NOT attisdropped")).all()}
            constraints = {row[0]: bool(row[1]) for row in connection.execute(text(
                "SELECT conname, convalidated FROM pg_constraint WHERE conrelid = to_regclass('issue_link') "
                "AND conname IN (:a, :b)"), {'a': CHECK, 'b': FK}).all()}
            index = connection.execute(text(
                "SELECT i.indisunique, i.indisvalid, pg_get_expr(i.indpred, i.indrelid) FROM pg_index i "
                "WHERE i.indexrelid = to_regclass(:name)"), {'name': INDEX}).first()
        return tables, columns, constraints, tuple(index) if index else None

    DONE = (set(TABLES), {'finding_id': False, 'group_id': False}, {CHECK: True, FK: True},
            (True, True, '(group_id IS NOT NULL)'))

    def to_previous_release(self):
        """The schema a database of the previous release has: no group tables, no group_id, finding_id NOT NULL."""
        with self.db.engine.begin() as connection:
            connection.execute(text(f'DROP INDEX IF EXISTS {INDEX}'))
            connection.execute(text(f'ALTER TABLE issue_link DROP CONSTRAINT IF EXISTS {CHECK}'))
            connection.execute(text(f'ALTER TABLE issue_link DROP CONSTRAINT IF EXISTS {FK}'))
            connection.execute(text('ALTER TABLE issue_link DROP COLUMN IF EXISTS group_id'))
            connection.execute(text('ALTER TABLE issue_link ALTER COLUMN finding_id SET NOT NULL'))
            connection.execute(text('DROP TABLE IF EXISTS n_issue_group_member, n_issue_group'))

    def legacy_rows(self):
        """The rows, read in a transaction that is ended at once: an open one would hold up CREATE INDEX
        CONCURRENTLY, which waits for every older snapshot."""
        self.db.session.rollback()
        rows = [tuple(row) for row in self.db.session.execute(text(
            "SELECT id, finding_id, tracker_type, issue_number, link_state, status FROM issue_link ORDER BY id")).all()]
        self.db.session.rollback()
        return rows

    def test_the_boot_applied_it_once_after_228(self):
        from services.migration_service import _migration_list
        names = [name for name, _ in _migration_list()]
        self.assertEqual(names.index(NAME), names.index('228_create_issue_rule_tables') + 1)
        self.assertEqual(self.state(), self.DONE)
        self.assertEqual(self.db.session.execute(text("SELECT count(*) FROM migration_history WHERE name = :n"),
                                                 {'n': NAME}).scalar(), 1)

    def test_from_the_previous_release_it_adds_everything_and_touches_no_row(self):
        self.to_previous_release()
        self.db.session.execute(text(
            "INSERT INTO issue_link (finding_id, tracker_type, issue_number, link_state, status) "
            "VALUES (901, 'gitlab', '7', 'linked', 'opened'), (902, 'jira', 'SEC-1', 'orphaned', 'closed')"))
        self.db.session.commit()
        before = self.legacy_rows()
        self.migrate(self.app)
        self.assertEqual(self.state(), self.DONE)
        self.assertEqual(self.legacy_rows(), before)
        self.assertEqual(self.db.session.execute(text(
            "SELECT count(*) FROM issue_link WHERE group_id IS NOT NULL")).scalar(), 0)
        self.migrate(self.app)
        self.assertEqual(self.state(), self.DONE)
        self.assertEqual(self.legacy_rows(), before)
        self.db.session.execute(text("DELETE FROM issue_link WHERE finding_id IN (901, 902)"))
        self.db.session.commit()

    def test_a_check_left_not_valid_is_validated(self):
        with self.db.engine.begin() as connection:
            connection.execute(text(f'ALTER TABLE issue_link DROP CONSTRAINT {CHECK}'))
            connection.execute(text(f'ALTER TABLE issue_link ADD CONSTRAINT {CHECK} '
                                    'CHECK ((finding_id IS NULL) <> (group_id IS NULL)) NOT VALID'))
        self.assertEqual(self.state()[2][CHECK], False)
        self.migrate(self.app)
        self.assertEqual(self.state(), self.DONE)

    def test_the_constraints_hold(self):
        from sqlalchemy.exc import IntegrityError
        for values in ("(NULL, NULL, 'gitlab')", "(903, 999999, 'gitlab')"):
            with self.subTest(values), self.assertRaises(IntegrityError):
                self.db.session.execute(text(
                    f"INSERT INTO issue_link (finding_id, group_id, tracker_type) VALUES {values}"))
            self.db.session.rollback()

    def test_a_rerun_behind_a_reader_of_every_table_does_not_wait(self):
        reader = self.db.engine.connect()
        transaction = reader.begin()
        try:
            for table in TABLES + ('issue_link', 'n_finding', 'n_product', 'n_issue_rule'):
                reader.execute(text(f'LOCK TABLE {table} IN ACCESS SHARE MODE'))
            done = threading.Event()

            def again():
                with self.app.app_context():
                    self.migrate(self.app)
                done.set()
            worker = threading.Thread(target=again)
            worker.start()
            worker.join(4)
            self.assertTrue(done.is_set(), 'a re-run waited for a lock')
        finally:
            transaction.rollback()
            reader.close()

    def test_a_build_behind_an_open_writer_times_out_as_a_lock_timeout_and_the_next_run_repairs_it(self):
        """Review 088: the concurrent build waits for every open writer of issue_link (an old pod's transaction during
        a rolling deploy). Its AUTOCOMMIT connection carries a session lock_timeout, so the wait ends as
        LockNotAvailable (what the runner retries, MIG-01) instead of never; the setting is put back to the
        connection's own value before it returns to the pool; and the INVALID index the cut-short build leaves is
        rebuilt by the next run."""
        from unittest.mock import patch
        from services import migration_service
        with self.db.engine.begin() as connection:
            connection.execute(text(f'DROP INDEX IF EXISTS {INDEX}'))
        with self.db.engine.connect() as connection:
            own_value = connection.execute(text('SHOW lock_timeout')).scalar()
        self.assertNotEqual(own_value, '300ms')
        seen = []
        real_reset = migration_service._reset_session_lock_timeout

        def recording_reset(conn):
            real_reset(conn)
            seen.append(conn.execute(text('SHOW lock_timeout')).scalar())

        writer = self.db.engine.connect()
        transaction = writer.begin()
        outcome = {}
        try:
            writer.execute(text('LOCK TABLE issue_link IN ROW EXCLUSIVE MODE'))

            def build():
                try:
                    with self.app.app_context():
                        self.migrate(self.app)
                except Exception as exc:          # noqa: BLE001 - the test reads it below
                    outcome['error'] = exc
                outcome['finished'] = True
            with patch.object(migration_service, 'M202_LOCK_TIMEOUT', '300ms'), \
                    patch.object(migration_service, '_reset_session_lock_timeout', recording_reset):
                worker = threading.Thread(target=build)
                worker.start()
                worker.join(15)
            self.assertTrue(outcome.get('finished'), 'the concurrent build waited without a bound')
        finally:
            transaction.rollback()
            writer.close()
        self.assertIn('error', outcome)
        self.assertTrue(migration_service._is_lock_timeout(outcome['error']), repr(outcome['error']))
        self.assertEqual(seen, [own_value])                            # the session bound did not leak
        index = self.state()[3]
        self.assertIsNotNone(index, 'the cut-short build left no index behind')
        self.assertFalse(index[1])                                      # INVALID
        self.migrate(self.app)
        self.assertEqual(self.state(), self.DONE)


if __name__ == '__main__':
    unittest.main()
