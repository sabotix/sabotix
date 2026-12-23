"""PARSE-14 part 1: migration 214 (`n_parser_definition` v2 columns, `n_parser_definition_revision`) on PostgreSQL.

Schema only, safe to run again, and the models behave: a v1 row reads with the defaults, a revision row is unique per
(definition, revision) and goes with its definition. Runs against the disposable test database `pg_support` points at.
"""
import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import text  # noqa: E402

from tests import pg_support  # noqa: E402

MIGRATION = '214_parser_definition_v2_and_revisions'
COLUMNS = ('schema_version', 'definition', 'revision', 'origin', 'updated_at', 'updated_by')


class Migration214TestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        from services.migration_service import run_migrations
        run_migrations(self.app)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _columns(self):
        with self.db.engine.connect() as conn:
            return {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_parser_definition') "
                "AND attnum > 0 AND NOT attisdropped")).all()}

    def _table_exists(self):
        with self.db.engine.connect() as conn:
            return conn.execute(text("SELECT to_regclass('n_parser_definition_revision')")).scalar() is not None

    def _history(self):
        from models import Migration
        return {m.name for m in self.db.session.query(Migration).all()}

    def test_the_migration_is_registered_and_applied_at_boot(self):
        from services.migration_service import _migration_list
        names = [name for name, _fn in _migration_list()]
        self.assertIn(MIGRATION, names)
        # 215 is RPT-01's: it follows this one on the same train, so this one is no longer last.
        if '215_scan_report_metadata_and_table' in names:
            self.assertEqual(names.index(MIGRATION) + 1, names.index('215_scan_report_metadata_and_table'))
        else:
            self.assertEqual(names.index(MIGRATION), len(names) - 1)
        # 213 is LOGIN-06's (merged on the same train): when present it runs before this one.
        if '213_dashboard_user_keycloak_subject' in names:
            self.assertLess(names.index('213_dashboard_user_keycloak_subject'), names.index(MIGRATION))
        self.assertIn(MIGRATION, self._history())
        self.assertTrue(COLUMNS[0] in self._columns())
        self.assertTrue(self._table_exists())

    def test_it_adds_what_is_missing_and_runs_again_without_change(self):
        from services.migration_service import run_migrations
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            conn.execute(text('DROP TABLE IF EXISTS n_parser_definition_revision'))
            for column in COLUMNS:
                conn.execute(text(f'ALTER TABLE n_parser_definition DROP COLUMN IF EXISTS {column}'))
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})
        self.assertFalse(set(COLUMNS) & self._columns())
        self.assertFalse(self._table_exists())
        run_migrations(self.app)
        self.assertTrue(set(COLUMNS) <= self._columns())
        self.assertTrue(self._table_exists())
        self.assertIn(MIGRATION, self._history())
        # Half-applied (an interrupted earlier run): only the missing half is added.
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_parser_definition DROP COLUMN origin'))
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})
        run_migrations(self.app)
        self.assertTrue(set(COLUMNS) <= self._columns())
        run_migrations(self.app)
        self.assertTrue(set(COLUMNS) <= self._columns())
        with self.db.engine.connect() as conn:
            # Not the catalogue view with an indexdef predicate: another worker's DROP SCHEMA failed that with "could not open
            # relation with OID" (FLAKE-214). pg_support reads this schema's table only.
            details = pg_support.index_details(conn, 'n_parser_definition_revision')
        unique = sum(1 for detail in details.values() if detail.unique)
        self.assertGreaterEqual(unique, 2)   # the primary key and (definition_id, revision)

    def test_a_v1_row_reads_with_the_defaults_and_a_v2_row_keeps_its_document(self):
        from models.native import NativeParserDefinition
        from services import parser_definition_schema as schema
        with self.db.engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO n_parser_definition (name, file_format, findings_path, field_mappings, severity_mapping, "
                "dedup_fields, created_by, is_active) VALUES ('legacy-v1', 'json', '$.a[*]', '{\"title\": \"t\"}', "
                "'{}', '[]', 'x@example.invalid', true)"))
        row = self.db.session.query(NativeParserDefinition).filter_by(name='legacy-v1').one()
        self.assertEqual(row.schema_version, 1)
        self.assertEqual(row.revision, 1)
        self.assertIsNone(row.definition)
        self.assertIsNone(row.origin)
        self.assertFalse(schema.is_v2(row))
        doc = {'schema_version': 2, 'file_format': 'json',
               'sections': [{'name': 's', 'findings_path': '$.a[*]', 'scan_class': 'vulnerability',
                             'fields': {'title': 't', 'severity': 's', 'unique_id': 'id'},
                             'severity': {'mapping': {}, 'unknown': 'Info'}}],
               'dedup_fields': ['unique_id_from_tool']}
        self.assertEqual(schema.validate(doc), [])
        v2 = NativeParserDefinition(name='v2-row', file_format='json', schema_version=2, definition=doc,
                                    dedup_fields=doc['dedup_fields'], created_by='x@example.invalid', origin='manual')
        self.db.session.add(v2)
        self.db.session.commit()
        self.db.session.expire_all()
        stored = self.db.session.query(NativeParserDefinition).filter_by(name='v2-row').one()
        self.assertTrue(schema.is_v2(stored))
        self.assertEqual(stored.definition['sections'][0]['name'], 's')

    def test_revisions_are_unique_per_definition_and_cascade(self):
        from sqlalchemy.exc import IntegrityError
        from models.native import NativeParserDefinition, NativeParserDefinitionRevision
        from services import parser_definition_schema as schema
        doc = {'schema_version': 2, 'file_format': 'csv',
               'sections': [{'name': 's', 'scan_class': 'vulnerability', 'fields': {'title': 'T', 'severity': 'S'},
                             'severity': {'mapping': {}, 'unknown': 'Info'}}],
               'dedup_fields': ['title']}
        definition = NativeParserDefinition(name='rev-test', file_format='csv', schema_version=2, definition=doc,
                                            dedup_fields=['title'], created_by='x@example.invalid')
        self.db.session.add(definition)
        self.db.session.flush()
        first = NativeParserDefinitionRevision(definition_id=definition.id, revision=1, snapshot=doc,
                                               identity_fields=schema.identity_fields(doc),
                                               created_by='x@example.invalid', note='first')
        self.db.session.add(first)
        self.db.session.commit()
        self.assertIsNotNone(first.created_at)
        self.assertEqual(len(definition.revisions), 1)
        duplicate = NativeParserDefinitionRevision(definition_id=definition.id, revision=1, snapshot=doc,
                                                   identity_fields={}, created_by='y@example.invalid')
        self.db.session.add(duplicate)
        with self.assertRaises(IntegrityError):
            self.db.session.commit()
        self.db.session.rollback()
        second = NativeParserDefinitionRevision(definition_id=definition.id, revision=2, snapshot=doc,
                                                identity_fields=schema.identity_fields(doc),
                                                created_by='x@example.invalid',
                                                created_at=datetime.now(timezone.utc).replace(tzinfo=None))
        self.db.session.add(second)
        self.db.session.commit()
        definition_id = definition.id
        self.db.session.delete(definition)
        self.db.session.commit()
        self.assertEqual(self.db.session.query(NativeParserDefinitionRevision)
                         .filter_by(definition_id=definition_id).count(), 0)


if __name__ == '__main__':
    unittest.main()
