"""Migration 274 (RUNNER-01 part 1.1, `274_scan_runner`): the runner registry table and the columns a lease will use.

- the schema build (`create_all`) and the migration end in the same place: the table `scan_runner` (no Product or Project
  column), its unique index on `token_hash`, five nullable columns on `manual_scan_job` with the partial index
  `idx_manual_scan_job_runner`, and the nullable `manual_scan_log_archive.received_bytes`;
- with everything in place a run reads the catalogue and issues no ALTER, CREATE or DROP and takes no lock;
- from the old shape it adds what is missing and returns True, a second run returns False and leaves the same schema, and
  an existing job and archive row keep their values (nothing is backfilled: the source holds no UPDATE or INSERT);
- the foreign key of `runner_id` is ON DELETE SET NULL, so deleting a runner row leaves the job;
- it is listed once under its number and recorded.
"""
import inspect
import os
import sys
import unittest

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('SECOPS_SKIP_DOTENV', '1')

from tests import pg_support, sql_counter

NAME = '274_scan_runner'
JOB_COLUMNS = {'runner_id': 'integer', 'runner_system_id': 'character varying', 'runner_leased_at':
               'timestamp without time zone', 'runner_state': 'character varying',
               'runner_failure_reason': 'character varying'}
RUNNER_COLUMNS = {
    # name: (type, nullable)
    'id': ('integer', 'NO'), 'name': ('character varying', 'NO'), 'token_hash': ('character varying', 'NO'),
    'token_prefix': ('character varying', 'NO'), 'token_rotated_at': ('timestamp without time zone', 'YES'),
    'tag_list': ('json', 'NO'), 'run_untagged': ('boolean', 'NO'), 'paused': ('boolean', 'NO'),
    'executor': ('character varying', 'YES'), 'version': ('character varying', 'YES'),
    'revision': ('character varying', 'YES'), 'contract': ('integer', 'YES'), 'info': ('json', 'YES'),
    'last_contact_at': ('timestamp without time zone', 'YES'), 'last_contact_addr': ('character varying', 'YES'),
    'created_by_user_id': ('character varying', 'YES'), 'created_by_email': ('character varying', 'YES'),
    'created_at': ('timestamp without time zone', 'NO'), 'deleted_at': ('timestamp without time zone', 'YES'),
}
RUNNER_LENGTHS = {'name': 100, 'token_hash': 64, 'token_prefix': 12, 'executor': 20, 'version': 40, 'revision': 40,
                  'last_contact_addr': 64, 'created_by_user_id': 100, 'created_by_email': 200}


class Migration274Test(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True)

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        from services.migration_service import _migrate_274_scan_runner
        self.migrate = _migrate_274_scan_runner
        self.restore()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def restore(self):
        """Bring the schema to the built shape (the previous test may have taken it apart)."""
        self.db.session.remove()
        self.migrate(self.app)

    def old_shape(self):
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('DROP INDEX IF EXISTS idx_manual_scan_job_runner'))
            conn.execute(text('ALTER TABLE manual_scan_job DROP COLUMN IF EXISTS runner_id, '
                              'DROP COLUMN IF EXISTS runner_system_id, DROP COLUMN IF EXISTS runner_leased_at, '
                              'DROP COLUMN IF EXISTS runner_state, DROP COLUMN IF EXISTS runner_failure_reason'))
            conn.execute(text('ALTER TABLE manual_scan_log_archive DROP COLUMN IF EXISTS received_bytes'))
            conn.execute(text('DROP TABLE IF EXISTS scan_runner'))

    def catalog(self):
        with self.db.engine.connect() as conn:
            columns = {(table, name): (data_type, nullable, default, length) for
                       table, name, data_type, nullable, default, length in conn.execute(text(
                           "SELECT table_name, column_name, data_type, is_nullable, column_default, "
                           "character_maximum_length FROM information_schema.columns "
                           "WHERE table_schema = current_schema() AND (table_name = 'scan_runner' OR "
                           "(table_name = 'manual_scan_job' AND column_name LIKE 'runner%') OR "
                           "(table_name = 'manual_scan_log_archive' AND column_name = 'received_bytes'))"))}
            indexes = {}
            for table in ('scan_runner', 'manual_scan_job'):
                for name, definition in pg_support.index_definitions(conn, table).items():
                    if name in ('uq_scan_runner_token_hash', 'idx_manual_scan_job_runner'):
                        indexes[name] = definition
            foreign_keys = sorted(conn.execute(text(
                "SELECT conrelid::regclass::text, pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE contype = 'f' AND (conrelid = to_regclass('scan_runner') OR "
                "confrelid = to_regclass('scan_runner'))")).all())
        return columns, indexes, foreign_keys

    def statements(self, run):
        with sql_counter.statements(self.db.engine) as seen:
            result = run()
        return result, list(seen)

    # -- the built shape ---------------------------------------------------------------------------------------

    def test_the_built_schema_has_the_whole_shape(self):
        columns, indexes, foreign_keys = self.catalog()
        runner = {name: (v[0], v[1]) for (table, name), v in columns.items() if table == 'scan_runner'}
        self.assertEqual(runner, RUNNER_COLUMNS)
        for name, length in RUNNER_LENGTHS.items():
            self.assertEqual(columns[('scan_runner', name)][3], length, name)
        self.assertIn('[]', columns[('scan_runner', 'tag_list')][2])
        self.assertIn('true', columns[('scan_runner', 'run_untagged')][2])
        self.assertIn('false', columns[('scan_runner', 'paused')][2])
        for name, data_type in JOB_COLUMNS.items():
            self.assertEqual(columns[('manual_scan_job', name)][:2], (data_type, 'YES'), name)
        self.assertEqual(columns[('manual_scan_job', 'runner_system_id')][3], 64)
        self.assertEqual(columns[('manual_scan_job', 'runner_state')][3], 16)
        self.assertEqual(columns[('manual_scan_job', 'runner_failure_reason')][3], 40)
        self.assertEqual(columns[('manual_scan_log_archive', 'received_bytes')][:2], ('bigint', 'YES'))

    def test_no_product_or_project_column_and_the_foreign_keys(self):
        columns, _indexes, foreign_keys = self.catalog()
        names = {name for (table, name) in columns if table == 'scan_runner'}
        self.assertFalse([name for name in names if 'product' in name or 'project' in name or 'scope' in name])
        runner_fks = [definition for table, definition in foreign_keys if table == 'scan_runner']
        self.assertEqual(len(runner_fks), 1)
        self.assertIn('REFERENCES dashboard_user(id) ON DELETE SET NULL', runner_fks[0])
        job_fks = [definition for table, definition in foreign_keys if table == 'manual_scan_job']
        self.assertEqual(len(job_fks), 1)
        self.assertIn('FOREIGN KEY (runner_id) REFERENCES scan_runner(id) ON DELETE SET NULL', job_fks[0])

    def test_the_indexes(self):
        _columns, indexes, _fks = self.catalog()
        self.assertEqual(set(indexes), {'uq_scan_runner_token_hash', 'idx_manual_scan_job_runner'})
        unique = indexes['uq_scan_runner_token_hash']
        self.assertIn('UNIQUE', unique)
        self.assertIn('(token_hash)', unique)
        partial = indexes['idx_manual_scan_job_runner']
        self.assertNotIn('UNIQUE', partial)
        self.assertIn('(runner_id)', partial)
        for status in ('dispatching', 'running', 'importing'):
            self.assertIn(status, partial)
        for status in ('queued', 'succeeded'):
            self.assertNotIn(status, partial)

    def test_the_unique_index_refuses_a_second_row_with_the_same_hash(self):
        from sqlalchemy.exc import IntegrityError
        insert = ("INSERT INTO scan_runner (name, token_hash, token_prefix, created_at) "
                  "VALUES ('a', :hash, 'srt_aaaaaaaa', now())")
        with self.db.engine.begin() as conn:
            conn.execute(text(insert), {'hash': 'f' * 64})
        with self.assertRaises(IntegrityError) as caught:
            with self.db.engine.begin() as conn:
                conn.execute(text(insert), {'hash': 'f' * 64})
        self.assertEqual(caught.exception.orig.pgcode, '23505')
        with self.db.engine.connect() as conn:
            row = conn.execute(text('SELECT tag_list::text, run_untagged, paused FROM scan_runner')).one()
        self.assertEqual(tuple(row), ('[]', True, False))
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM scan_runner'))

    def test_a_run_with_everything_in_place_reads_the_catalogue_and_changes_nothing(self):
        changed, seen = self.statements(lambda: self.migrate(self.app))
        self.assertFalse(changed)
        writes = [statement for statement in seen
                  if statement.lstrip().upper().startswith(('ALTER', 'CREATE', 'DROP', 'INSERT', 'UPDATE', 'DELETE'))
                  or 'lock_timeout' in statement]
        self.assertEqual(writes, [])

    # -- from the old shape --------------------------------------------------------------------------------------

    def test_from_the_old_shape_it_adds_what_is_missing_and_a_second_run_changes_nothing(self):
        built = self.catalog()
        self.old_shape()
        old_columns, old_indexes, old_fks = self.catalog()
        self.assertEqual(old_columns, {})
        self.assertEqual(old_indexes, {})
        self.assertEqual(old_fks, [])
        self.assertTrue(self.migrate(self.app))
        after_first = self.catalog()
        self.assertFalse(self.migrate(self.app))
        self.assertEqual(self.catalog(), after_first)
        # The migration builds what the models build (same columns, types, nullability, lengths, index definitions).
        self.assertEqual(after_first[0].keys(), built[0].keys())
        for key, value in built[0].items():
            self.assertEqual(after_first[0][key][:2], value[:2], key)
            self.assertEqual(after_first[0][key][3], value[3], key)
        self.assertEqual(after_first[1], built[1])
        self.assertEqual(after_first[2], built[2])

    def test_each_missing_piece_alone_is_added(self):
        for statement in ('DROP INDEX idx_manual_scan_job_runner',
                          'ALTER TABLE manual_scan_log_archive DROP COLUMN received_bytes',
                          'DROP INDEX uq_scan_runner_token_hash',
                          'ALTER TABLE manual_scan_job DROP COLUMN runner_state'):
            with self.subTest(statement=statement):
                self.db.session.remove()
                with self.db.engine.begin() as conn:
                    conn.execute(text(statement))
                self.assertTrue(self.migrate(self.app))
                self.assertFalse(self.migrate(self.app))

    def test_rows_that_exist_keep_their_values_and_nothing_is_backfilled(self):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        product = NativeProduct(name='m274-product')
        self.db.session.add(product)
        self.db.session.flush()
        project = NativeProject(name='m274-project', prod_type_id=product.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='m274', product_id=project.id)
        self.db.session.add(env)
        self.db.session.commit()
        env_id, project_id = env.id, project.id
        self.old_shape()
        with self.db.engine.begin() as conn:
            job_id = conn.execute(text(
                "INSERT INTO manual_scan_job (environment_id, project_id, ref, commit_sha, scope_paths, "
                "config_snapshot, scope_snapshot, status, generation, attempt, max_attempts, queued_at, created_at) "
                "VALUES (:e, :p, 'main', :sha, '[]', '{}', '{}', 'running', 0, 0, 2, now(), now()) RETURNING id"),
                {'e': env_id, 'p': project_id, 'sha': 'a' * 40}).scalar()
            conn.execute(text(
                "INSERT INTO manual_scan_log_archive (job_id, attempt, pod_uid, container_name, text, "
                "checksum_sha256, truncated, source, captured_at) "
                "VALUES (:j, 1, 'uid', 'scan', 'log', 'c', false, 'kubernetes', now())"), {'j': job_id})
        self.assertTrue(self.migrate(self.app))
        with self.db.engine.connect() as conn:
            job = conn.execute(text('SELECT ref, status, runner_id, runner_system_id, runner_leased_at, runner_state, '
                                    'runner_failure_reason FROM manual_scan_job')).one()
            archive = conn.execute(text('SELECT text, received_bytes FROM manual_scan_log_archive')).one()
        self.assertEqual(tuple(job), ('main', 'running', None, None, None, None, None))
        self.assertEqual(tuple(archive), ('log', None))
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM manual_scan_log_archive'))
            conn.execute(text('DELETE FROM manual_scan_job'))

    def test_deleting_a_runner_row_leaves_its_job(self):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        product = NativeProduct(name='m274-fk-product')
        self.db.session.add(product)
        self.db.session.flush()
        project = NativeProject(name='m274-fk-project', prod_type_id=product.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='m274-fk', product_id=project.id)
        self.db.session.add(env)
        self.db.session.commit()
        env_id, project_id = env.id, project.id
        with self.db.engine.begin() as conn:
            runner_id = conn.execute(text(
                "INSERT INTO scan_runner (name, token_hash, token_prefix, created_at) "
                "VALUES ('r', :h, 'srt_bbbbbbbb', now()) RETURNING id"), {'h': 'e' * 64}).scalar()
            conn.execute(text(
                "INSERT INTO manual_scan_job (environment_id, project_id, ref, commit_sha, scope_paths, "
                "config_snapshot, scope_snapshot, status, generation, attempt, max_attempts, queued_at, created_at, "
                "runner_id) VALUES (:e, :p, 'main', :sha, '[]', '{}', '{}', 'running', 0, 0, 2, now(), now(), :r)"),
                {'e': env_id, 'p': project_id, 'sha': 'a' * 40, 'r': runner_id})
            conn.execute(text('DELETE FROM scan_runner WHERE id = :r'), {'r': runner_id})
        with self.db.engine.connect() as conn:
            self.assertIsNone(conn.execute(text('SELECT runner_id FROM manual_scan_job')).scalar())
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM manual_scan_job'))

    # -- the runner ----------------------------------------------------------------------------------------------

    def test_it_backfills_nothing_and_is_listed_once_under_its_number_and_recorded(self):
        from services import migration_service
        source = inspect.getsource(migration_service._migrate_274_scan_runner)
        code = source.split('"""')[2]                       # the body, not the docstring
        self.assertNotIn('UPDATE ', code)
        self.assertNotIn('INSERT ', code)
        self.assertNotIn('dialect', code)
        names = [name for name, _ in migration_service._migration_list()]
        self.assertEqual(names.count(NAME), 1)
        self.assertEqual([name for name in names if name.startswith('274_')], [NAME])
        self.assertEqual(names.index(NAME), names.index('273_dependency_check_titles') + 1)
        self.assertIn(NAME, migration_service._applied_migrations())


if __name__ == '__main__':
    unittest.main()
