"""Migration 265 (DAST-20-A, `265_dast_scan_definition`): the host allow-list table and the columns of a DAST job.

- the schema build (`create_all`) and the migration end in the same place: `n_dast_scan_host` with its unique index (a
  NULL Product and a NULL port count as values) and its plain index, `manual_scan_job.kind` NOT NULL DEFAULT
  'repository', `target_url`, `target_host`, `ref` and `commit_sha` nullable, and the partial index on `target_host`
  for the in-flight statuses;
- with everything in place a run reads the catalogue and issues no ALTER, CREATE or DROP and takes no lock;
- from the old shape (no table, no columns, `ref` and `commit_sha` NOT NULL) it adds what is missing and returns True,
  and a second run changes nothing; a job row that exists keeps its values and takes the default `kind`, and nothing
  is backfilled (the source holds no UPDATE or INSERT);
- `DROP NOT NULL` runs only for a column the catalogue says is NOT NULL;
- it is listed once under its number and recorded.
"""
import inspect
import os
import sys
import unittest

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('SECOPS_SKIP_DOTENV', '1')

from tests import pg_support, sql_counter

NAME = '265_dast_scan_definition'


class Migration265Test(unittest.TestCase):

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
        from services.migration_service import _migrate_265_dast_scan_definition
        self.migrate = _migrate_265_dast_scan_definition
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
            conn.execute(text('DROP TABLE IF EXISTS n_dast_scan_host'))
            conn.execute(text('ALTER TABLE manual_scan_job DROP COLUMN IF EXISTS kind, '
                              'DROP COLUMN IF EXISTS target_url, DROP COLUMN IF EXISTS target_host'))
            conn.execute(text('DELETE FROM manual_scan_job'))
            conn.execute(text('ALTER TABLE manual_scan_job ALTER COLUMN ref SET NOT NULL, '
                              'ALTER COLUMN commit_sha SET NOT NULL'))

    def catalog(self):
        with self.db.engine.connect() as conn:
            columns = {(table, name): (nullable, default, length) for table, name, nullable, default, length in conn.execute(
                text("SELECT table_name, column_name, is_nullable, column_default, character_maximum_length "
                     "FROM information_schema.columns WHERE table_schema = current_schema() AND "
                     "((table_name = 'manual_scan_job' AND column_name IN ('kind', 'target_url', 'target_host', 'ref', "
                     "'commit_sha')) OR table_name = 'n_dast_scan_host')"))}
            wanted = ('uq_n_dast_scan_host_scope', 'idx_n_dast_scan_host_product_type', 'idx_manual_scan_job_dast_host')
            indexes = {name: definition for table in ('n_dast_scan_host', 'manual_scan_job')
                       for name, definition in pg_support.index_definitions(conn, table).items() if name in wanted}
        return columns, indexes

    def statements(self, run):
        with sql_counter.statements(self.db.engine) as seen:
            result = run()
        return result, list(seen)

    # -- the built shape ---------------------------------------------------------------------------------------

    def test_the_built_schema_has_the_whole_shape(self):
        columns, indexes = self.catalog()
        self.assertEqual(columns[('manual_scan_job', 'kind')][0], 'NO')
        self.assertIn("'repository'", columns[('manual_scan_job', 'kind')][1])
        self.assertEqual(columns[('manual_scan_job', 'target_url')][0::2], ('YES', 2048))
        self.assertEqual(columns[('manual_scan_job', 'target_host')][0::2], ('YES', 255))
        self.assertEqual(columns[('manual_scan_job', 'ref')][0], 'YES')
        self.assertEqual(columns[('manual_scan_job', 'commit_sha')][0], 'YES')
        self.assertEqual(columns[('n_dast_scan_host', 'product_type_id')][0], 'YES')
        self.assertEqual(columns[('n_dast_scan_host', 'port')][0], 'YES')
        self.assertEqual(columns[('n_dast_scan_host', 'schemes')][0], 'NO')
        self.assertEqual(columns[('n_dast_scan_host', 'active_allowed')][0], 'NO')
        self.assertIn('false', columns[('n_dast_scan_host', 'active_allowed')][1])
        self.assertEqual(columns[('n_dast_scan_host', 'disabled_at')][0], 'YES')
        self.assertEqual(set(indexes), {'uq_n_dast_scan_host_scope', 'idx_n_dast_scan_host_product_type',
                                        'idx_manual_scan_job_dast_host'})
        self.assertIn('UNIQUE', indexes['uq_n_dast_scan_host_scope'])
        self.assertIn('COALESCE(product_type_id, 0)', indexes['uq_n_dast_scan_host_scope'])
        self.assertIn('COALESCE(port, 0)', indexes['uq_n_dast_scan_host_scope'])
        for status in ('queued', 'dispatching', 'running', 'importing'):
            self.assertIn(status, indexes['idx_manual_scan_job_dast_host'])
        self.assertNotIn('succeeded', indexes['idx_manual_scan_job_dast_host'])

    def test_a_null_owner_and_a_null_port_are_values_for_the_unique_index(self):
        with self.db.engine.begin() as conn:
            conn.execute(text("INSERT INTO n_dast_scan_host (host, created_at) VALUES ('shared.example.com', now())"))
            conn.execute(text("INSERT INTO n_dast_scan_host (host, port, created_at) "
                              "VALUES ('shared.example.com', 8443, now())"))
        for statement in ("INSERT INTO n_dast_scan_host (host, created_at) VALUES ('shared.example.com', now())",
                          "INSERT INTO n_dast_scan_host (host, port, created_at) "
                          "VALUES ('shared.example.com', 8443, now())"):
            with self.subTest(statement=statement):
                with self.assertRaises(IntegrityError) as caught:
                    with self.db.engine.begin() as conn:
                        conn.execute(text(statement))
                self.assertEqual(caught.exception.orig.pgcode, '23505')
        with self.db.engine.connect() as conn:
            row = conn.execute(text("SELECT schemes, active_allowed, created_at FROM n_dast_scan_host LIMIT 1")).one()
        self.assertEqual((row[0], row[1]), ('https', False))
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM n_dast_scan_host'))

    def test_a_run_with_everything_in_place_reads_the_catalogue_and_changes_nothing(self):
        changed, seen = self.statements(lambda: self.migrate(self.app))
        self.assertFalse(changed)
        writes = [statement for statement in seen
                  if statement.lstrip().upper().startswith(('ALTER', 'CREATE', 'DROP', 'INSERT', 'UPDATE', 'DELETE'))
                  or 'lock_timeout' in statement]
        self.assertEqual(writes, [])

    # -- from the old shape --------------------------------------------------------------------------------------

    def test_from_the_old_shape_it_adds_what_is_missing_and_a_second_run_changes_nothing(self):
        self.old_shape()
        columns, indexes = self.catalog()
        self.assertNotIn(('manual_scan_job', 'kind'), columns)
        self.assertEqual(columns[('manual_scan_job', 'ref')][0], 'NO')
        self.assertEqual(indexes, {})
        self.assertTrue(self.migrate(self.app))
        self.assertFalse(self.migrate(self.app))
        built, built_indexes = self.catalog()
        self.assertEqual(built[('manual_scan_job', 'ref')][0], 'YES')
        self.assertEqual(built[('manual_scan_job', 'commit_sha')][0], 'YES')
        self.assertEqual(built[('manual_scan_job', 'kind')][0], 'NO')
        self.assertEqual(set(built_indexes), {'uq_n_dast_scan_host_scope', 'idx_n_dast_scan_host_product_type',
                                              'idx_manual_scan_job_dast_host'})

    def test_a_job_that_exists_keeps_its_values_and_takes_the_default_kind(self):
        from models import db
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        product = NativeProduct(name='m265-product')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name='m265-project', prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='m265', product_id=project.id)
        db.session.add(env)
        db.session.commit()
        env_id, project_id = env.id, project.id
        self.old_shape()
        with self.db.engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO manual_scan_job (environment_id, project_id, ref, commit_sha, scope_paths, config_snapshot, "
                "scope_snapshot, status, generation, attempt, max_attempts, queued_at, created_at) VALUES "
                "(:e, :p, 'main', :sha, '[]', '{}', '{}', 'succeeded', 0, 0, 2, now(), now())"),
                {'e': env_id, 'p': project_id, 'sha': 'a' * 40})
        self.assertTrue(self.migrate(self.app))
        with self.db.engine.connect() as conn:
            row = conn.execute(text('SELECT ref, commit_sha, kind, target_url, target_host FROM manual_scan_job')).one()
        self.assertEqual(tuple(row), ('main', 'a' * 40, 'repository', None, None))
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM manual_scan_job'))

    def test_drop_not_null_runs_only_for_a_column_that_is_not_null(self):
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE manual_scan_job ALTER COLUMN commit_sha SET NOT NULL'))
        changed, seen = self.statements(lambda: self.migrate(self.app))
        self.assertTrue(changed)
        drops = [statement for statement in seen if 'DROP NOT NULL' in statement]
        self.assertEqual(len(drops), 1)
        self.assertIn('commit_sha', drops[0])
        self.assertNotIn('ref ', drops[0])
        columns, _indexes = self.catalog()
        self.assertEqual(columns[('manual_scan_job', 'commit_sha')][0], 'YES')

    def test_a_missing_table_alone_is_created_from_its_model(self):
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('DROP TABLE n_dast_scan_host'))
        self.assertTrue(self.migrate(self.app))
        self.assertFalse(self.migrate(self.app))
        _columns, indexes = self.catalog()
        self.assertIn('uq_n_dast_scan_host_scope', indexes)

    # -- the runner ----------------------------------------------------------------------------------------------

    def test_it_backfills_nothing_and_is_listed_once_under_its_number_and_recorded(self):
        from services import migration_service
        source = inspect.getsource(migration_service._migrate_265_dast_scan_definition)
        code = source.split('"""')[2]                       # the body, not the docstring
        self.assertNotIn('UPDATE ', code)
        self.assertNotIn('INSERT ', code)
        self.assertNotIn('dialect', code)
        names = [name for name, _ in migration_service._migration_list()]
        self.assertEqual(names.count(NAME), 1)
        self.assertEqual([name for name in names if name.startswith('265_')], [NAME])
        self.assertEqual(names.index(NAME), names.index('264_dast_route_move_kind') + 1)
        self.assertIn(NAME, migration_service._applied_migrations())


if __name__ == '__main__':
    unittest.main()
