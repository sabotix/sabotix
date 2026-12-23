"""Independent 0.8.8 release-review regressions.

These tests intentionally describe required behaviour, not the current implementation.  They fail on the reviewed
tree and are expected to pass after the corresponding defects are fixed.
"""
import os
import sys
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402


class Release088ReviewTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def _client_as(self, user_id):
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['_user_id'] = user_id
            session['_fresh'] = True
        return client

    @staticmethod
    def _answer(client, path):
        response = client.get(path)
        with client.session_transaction() as session:
            flashes = tuple(session.get('_flashes') or ())
        return response.status_code, urlparse(response.headers.get('Location', '')).path, flashes

    def test_hidden_scan_report_is_indistinguishable_from_missing_report(self):
        """A user without the owner grant must not be able to enumerate report primary keys."""
        from models import User, db
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanReport

        outsider = User(id='review-sol088-outsider', name='Outsider', email='review-sol088@example.com')
        outsider.role = 'user'
        portfolio = NativeProduct(name='review-sol088-portfolio')
        db.session.add_all([outsider, portfolio])
        db.session.flush()
        project = NativeProject(name='review-sol088-project', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        environment = NativeEnvironment(name='Release', product_id=project.id)
        db.session.add(environment)
        db.session.flush()
        report = NativeScanReport(
            report_no='SR-2026-REVIEW', revision=1, environment_id=environment.id,
            project_id=project.id, language='en', options={}, status='queued')
        db.session.add(report)
        db.session.commit()

        hidden = self._answer(self._client_as(outsider.id), f'/reports/scan/{report.id}/')
        missing = self._answer(self._client_as(outsider.id), f'/reports/scan/{report.id + 1000000}/')

        self.assertEqual(hidden, missing,
                         'a different status, redirect, or flash discloses that the hidden report id exists')

    def test_migration_229_bounds_concurrent_index_lock_wait(self):
        """The AUTOCOMMIT connection must set lock_timeout before concurrent index DDL."""
        from services import migration_service as migration

        class Result:
            def __init__(self, statement):
                self.statement = statement

            def scalar(self):
                if 'indisvalid' in self.statement:
                    return None                 # the index is absent, so the migration builds it
                return 'already-present'       # both new tables already exist

            def first(self):
                if 'pg_attribute' in self.statement:
                    return (False,)             # both issue_link columns exist and are nullable
                if 'pg_constraint' in self.statement:
                    return (True,)              # both constraints already exist and are validated
                return None

        class Connection:
            def __init__(self, statements):
                self.statements = statements

            def execute(self, statement, _parameters=None):
                sql = str(statement)
                self.statements.append(sql)
                return Result(sql)

            def begin_nested(self):
                return nullcontext()

            def execution_options(self, **_options):
                return self

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        class Engine:
            def __init__(self):
                self.transactional = []
                self.autocommit = []

            def begin(self):
                return Connection(self.transactional)

            def connect(self):
                return Connection(self.autocommit)

        engine = Engine()
        fake_db = SimpleNamespace(engine=engine)
        fake_app = SimpleNamespace(app_context=lambda: nullcontext())
        with patch.object(migration, 'db', fake_db):
            migration._migrate_229_issue_groups_and_issue_link_group_id(fake_app)

        create_at = next(i for i, sql in enumerate(engine.autocommit)
                         if 'CREATE UNIQUE INDEX CONCURRENTLY' in sql)
        self.assertTrue(any('lock_timeout' in sql.lower() for sql in engine.autocommit[:create_at]),
                        'migration 229 can wait forever behind an open transaction during production boot')


if __name__ == '__main__':
    unittest.main()
