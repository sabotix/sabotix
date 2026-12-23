"""Migration 183: one environment per name in a Project, as a unique index on n_environment (product_id, name).

- A fresh schema gets the index from the model (`create_all`); the migration finds it and is recorded.
- A schema upgraded from 0.8.0 (no index) gets it from the migration, and a second run changes nothing.
- A schema with two environments of one name in one Project is refused: every pair is logged, nothing is built or
  merged, the migration stays unrecorded, and once a person renames one of the pair the next boot applies it.
- Behind a transaction that is writing environments it waits at most its lock_timeout, then stays unrecorded.
"""
import os
import time
import unittest

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from tests import pg_support

MIGRATION = '183_unique_environment_name_per_project'
INDEX = 'uq_n_environment_product_name'


class Migration183TestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers ---------------------------------------------------------------------------------------------------

    def _index_definition(self):
        """This schema's definition of the index, or None (read per table: see `pg_support.index_details`)."""
        return pg_support.index_definitions(self.db.session, 'n_environment').get(INDEX)

    def _recorded(self):
        return self.db.session.execute(text("SELECT count(*) FROM migration_history WHERE name = :name"),
                                       {'name': MIGRATION}).scalar()

    def _as_upgraded_from_080(self):
        """The schema of an installation that ran 0.8.0: no index, 183 not recorded."""
        self.db.session.execute(text(f'DROP INDEX {INDEX}'))
        self.db.session.execute(text("DELETE FROM migration_history WHERE name = :name"), {'name': MIGRATION})
        self.db.session.commit()

    def _project(self, name):
        from models.native import NativeProduct, NativeProject
        portfolio = NativeProduct(name=f'{name}-portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.commit()
        return project

    def _environment(self, project, name):
        from models.native import NativeEnvironment
        environment = NativeEnvironment(product_id=project.id, name=name)
        self.db.session.add(environment)
        self.db.session.commit()
        return environment

    def _migrate(self):
        from services.migration_service import _migrate_183_unique_environment_name_per_project
        _migrate_183_unique_environment_name_per_project(self.app)

    # -- tests -----------------------------------------------------------------------------------------------------

    def test_a_fresh_schema_has_the_index_and_the_migration_recorded(self):
        definition = self._index_definition()
        self.assertIn('CREATE UNIQUE INDEX uq_n_environment_product_name', definition)
        self.assertIn('(product_id, name)', definition)
        self.assertEqual(self._recorded(), 1)

    def test_an_upgraded_schema_gets_the_index_and_a_second_run_changes_nothing(self):
        from models.native import NativeEnvironment
        from services.migration_service import run_migrations
        from services.scan_stream_service import is_environment_name_conflict
        self._as_upgraded_from_080()
        project = self._project('m183-clean')
        self._environment(project, 'Development')
        self._environment(project, 'Staging')
        self._environment(self._project('m183-other'), 'Development')   # the same name in another Project
        self.assertIsNone(self._index_definition())

        run_migrations(self.app)
        self.assertEqual(self._recorded(), 1)
        definition = self._index_definition()
        self.assertIn('CREATE UNIQUE INDEX uq_n_environment_product_name', definition)
        self.assertIn('(product_id, name)', definition)

        self._migrate()
        self.assertEqual(self._index_definition(), definition)

        # The database now refuses a second 'Development' in the Project, and says which index refused it.
        self.db.session.add(NativeEnvironment(product_id=project.id, name='Development'))
        with self.assertRaises(IntegrityError) as refused:
            self.db.session.commit()
        self.db.session.rollback()
        self.assertTrue(is_environment_name_conflict(refused.exception))

    def test_a_duplicate_pair_is_refused_logged_and_left_unapplied_until_it_is_resolved(self):
        from models.native import NativeEnvironment
        from services.migration_service import MigrationRefused, run_migrations
        self._as_upgraded_from_080()
        project = self._project('m183-dup')
        first = self._environment(project, 'Tag Release')
        second = self._environment(project, 'Tag Release')
        self._environment(project, 'Development')
        first_id, second_id, project_id = first.id, second.id, project.id

        with self.assertLogs('services.migration_service', level='ERROR') as logs:
            with self.assertRaises(MigrationRefused):
                self._migrate()
        refusal = next(line for line in logs.output if '183: REFUSED' in line)
        self.assertIn(f"project {project_id} ('m183-dup') environment 'Tag Release': ids [{first_id}, {second_id}]",
                      refusal)
        self.assertIn('1 (project, name) pair(s)', refusal)
        self.assertNotIn("'Development'", refusal)
        self.assertIsNone(self._index_definition())

        # A boot: the refusal is logged, the migration is not recorded, nothing is merged or deleted.
        with self.assertLogs('services.migration_service', level='ERROR'):
            run_migrations(self.app)
        self.assertEqual(self._recorded(), 0)
        self.assertIsNone(self._index_definition())
        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(NativeEnvironment)
                         .filter_by(product_id=project_id, name='Tag Release').count(), 2)

        # A person renames one of the pair; the next boot applies the migration.
        self.db.session.get(NativeEnvironment, second_id).name = 'Tag Release (old)'
        self.db.session.commit()
        run_migrations(self.app)
        self.assertEqual(self._recorded(), 1)
        self.assertIsNotNone(self._index_definition())

    def test_it_waits_at_most_its_lock_timeout_behind_an_open_writer_and_stays_unapplied(self):
        from models.native import NativeEnvironment
        self._as_upgraded_from_080()
        project_id = self._project('m183-busy').id

        writer = Session(self.db.engine)
        try:
            writer.add(NativeEnvironment(product_id=project_id, name='in flight'))
            writer.flush()   # an import's new environment, not committed yet: the table's writers hold it
            started = time.monotonic()
            with self.assertRaises(OperationalError) as timed_out:
                self._migrate()
            waited = time.monotonic() - started
        finally:
            writer.rollback()
            writer.close()
        self.assertEqual(getattr(timed_out.exception.orig, 'pgcode', None), pg_support.LOCK_NOT_AVAILABLE)
        self.assertLess(waited, 15)
        self.assertIsNone(self._index_definition())

        self._migrate()   # the writer is gone: the next run builds it
        self.assertIsNotNone(self._index_definition())


if __name__ == '__main__':
    unittest.main()
