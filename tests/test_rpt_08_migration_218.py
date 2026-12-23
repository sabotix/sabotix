"""RPT-08 part 1: migration 218 (`n_scan_report` portfolio scope) on PostgreSQL, the model, and what the RPT-01 code
does with a report that has no environment or no project.

* The migration: `environment_id` and `project_id` lose NOT NULL; `kind`, `product_type_id` (foreign key to
  `n_product_type`, indexed) and `scope_json` are added; every existing row stays an environment report; a re-run
  changes nothing; and it works in either order with RPT-06's 217, which adds the same `kind` column (simulated here
  with that migration's SQL).
* The model: a portfolio row round-trips.
* Fail closed (updated in part 4, which gives a portfolio report its own rule): an owner of only some covered
  projects reaches it nowhere; the list, the detail page and the verify page render without a project; the sweep
  renders a portfolio row whose portfolio exists and ends a row whose root is gone with a refusal.
"""
import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from sqlalchemy import text  # noqa: E402

from tests import pg_support  # noqa: E402

MIGRATION = '218_scan_report_portfolio_scope'
TABLE = 'n_scan_report'
INDEX = 'ix_n_scan_report_product_type_id'
PDF = b'%PDF-1.4\n% RPT-08 test\n%%EOF\n'

#: What RPT-06's migration 217 runs for `kind` (the same definition as 218's).
M217_KIND_SQL = "ALTER TABLE n_scan_report ADD COLUMN IF NOT EXISTS kind VARCHAR(20) NOT NULL DEFAULT 'environment'"


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        from services.migration_service import run_migrations
        run_migrations(self.app)
        self.app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'en')

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- data ----------------------------------------------------------------

    def world(self):
        from models.dashboard import User
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeProjectMember
        s = self.db.session
        for uid, role in (('r8-admin', 'admin'), ('r8-secadmin', 'sec_admin'), ('r8-owner', 'user')):
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            user.locale = 'en'
            s.add(user)
        portfolio = NativeProduct(name='r8-portfolio')
        s.add(portfolio)
        s.flush()
        project = NativeProject(name='r8-project', prod_type_id=portfolio.id)
        s.add(project)
        s.flush()
        environment = NativeEnvironment(name='Release', product_id=project.id)
        s.add(environment)
        s.flush()
        s.add(NativeProjectMember(product_id=project.id, user_id='r8-owner', access_level='owner'))
        s.commit()
        self.portfolio_id, self.project_id, self.environment_id = portfolio.id, project.id, environment.id

    def report(self, **fields):
        from models.native import NativeScanReport
        row = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session), language='en',
                               options={'run': 'latest'}, **fields)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def ready_portfolio_report(self):
        return self.report(kind='portfolio', product_type_id=self.portfolio_id, status='ready', pdf_data=PDF,
                           pdf_sha256=hashlib.sha256(PDF).hexdigest(), size_bytes=len(PDF),
                           scope_json={'project_ids': [self.project_id]})

    def client_as(self, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    # -- catalog -------------------------------------------------------------

    def columns(self):
        with self.db.engine.connect() as conn:
            return {row[0]: row[1] for row in conn.execute(text(
                "SELECT attname, attnotnull FROM pg_attribute WHERE attrelid = to_regclass(:t) "
                "AND attnum > 0 AND NOT attisdropped"), {'t': TABLE}).all()}

    def has_index(self):
        with self.db.engine.connect() as conn:
            return conn.execute(text('SELECT to_regclass(:name)'), {'name': INDEX}).scalar() is not None

    def history(self):
        from models import Migration
        return {m.name for m in self.db.session.query(Migration).all()}

    def undo_218(self):
        """The table as migration 215 made it (only valid while no row lacks an environment or a project)."""
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            conn.execute(text(f'DROP INDEX IF EXISTS {INDEX}'))
            conn.execute(text(f'ALTER TABLE {TABLE} DROP COLUMN IF EXISTS product_type_id, '
                              'DROP COLUMN IF EXISTS scope_json, DROP COLUMN IF EXISTS kind'))
            conn.execute(text(f'ALTER TABLE {TABLE} ALTER COLUMN environment_id SET NOT NULL, '
                              'ALTER COLUMN project_id SET NOT NULL'))
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})

    def assert_218_shape(self):
        columns = self.columns()
        self.assertFalse(columns['environment_id'])
        self.assertFalse(columns['project_id'])
        self.assertTrue(columns['kind'])
        self.assertFalse(columns['product_type_id'])
        self.assertIn('scope_json', columns)
        self.assertTrue(self.has_index())


class Migration218TestCase(_Base):

    def test_it_is_registered_after_215_and_applied_at_boot(self):
        from services.migration_service import _migration_list
        names = [name for name, _fn in _migration_list()]
        self.assertGreater(names.index(MIGRATION), names.index('215_scan_report_metadata_and_table'))
        self.assertIn(MIGRATION, self.history())
        self.assert_218_shape()

    def test_the_foreign_key_and_the_index_are_on_product_type_id(self):
        from sqlalchemy import inspect
        inspector = inspect(self.db.engine)
        foreign_keys = [fk for fk in inspector.get_foreign_keys(TABLE) if fk['constrained_columns'] == ['product_type_id']]
        self.assertEqual([(fk['referred_table'], fk['referred_columns']) for fk in foreign_keys],
                         [('n_product_type', ['id'])])
        self.assertTrue(any(i['column_names'] == ['product_type_id'] for i in inspector.get_indexes(TABLE)))

    def test_it_adds_what_is_missing_keeps_the_rows_and_runs_again_without_change(self):
        from models.native import NativeScanReport
        from services.migration_service import run_migrations
        self.world()
        old = self.report(environment_id=self.environment_id, project_id=self.project_id)
        self.undo_218()
        self.assertNotIn('kind', self.columns())
        self.assertTrue(self.columns()['environment_id'])
        run_migrations(self.app)
        self.assert_218_shape()
        self.assertIn(MIGRATION, self.history())
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReport, old)
        self.assertEqual((stored.kind, stored.environment_id, stored.project_id, stored.product_type_id,
                          stored.scope_json), ('environment', self.environment_id, self.project_id, None, None))
        # Again, with the history entry removed: nothing is added twice, nothing fails.
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})
        run_migrations(self.app)
        self.assert_218_shape()
        self.assertIn(MIGRATION, self.history())

    def test_half_applied_gets_only_the_missing_part(self):
        from services.migration_service import run_migrations
        self.undo_218()
        with self.db.engine.begin() as conn:      # the NOT NULLs and the index are the only things missing
            conn.execute(text(f'ALTER TABLE {TABLE} ADD COLUMN kind VARCHAR(20) NOT NULL DEFAULT \'environment\', '
                              'ADD COLUMN scope_json JSON'))
        run_migrations(self.app)
        self.assert_218_shape()
        self.undo_218()
        with self.db.engine.begin() as conn:      # only the index is gone
            conn.execute(text(f'ALTER TABLE {TABLE} ADD COLUMN kind VARCHAR(20) NOT NULL DEFAULT \'environment\', '
                              'ADD COLUMN scope_json JSON, ADD COLUMN product_type_id INTEGER REFERENCES n_product_type (id)'))
            conn.execute(text(f'ALTER TABLE {TABLE} ALTER COLUMN environment_id DROP NOT NULL, '
                              'ALTER COLUMN project_id DROP NOT NULL'))
        run_migrations(self.app)
        self.assert_218_shape()

    def test_217_first_then_218(self):
        """RPT-06's migration added `kind` before this one ran: 218 skips it and adds the rest."""
        from services.migration_service import run_migrations
        self.world()
        old = self.report(environment_id=self.environment_id, project_id=self.project_id)
        self.undo_218()
        with self.db.engine.begin() as conn:
            conn.execute(text(M217_KIND_SQL))
            conn.execute(text(f"UPDATE {TABLE} SET kind = 'delta' WHERE id = :id"), {'id': old})
        run_migrations(self.app)
        self.assert_218_shape()
        with self.db.engine.connect() as conn:
            self.assertEqual(conn.execute(text(f'SELECT kind FROM {TABLE} WHERE id = :id'), {'id': old}).scalar(),
                             'delta')      # 218 does not touch a value 217's world has set

    def test_218_first_then_217(self):
        """This migration ran first: RPT-06's `ADD COLUMN IF NOT EXISTS kind` changes nothing afterwards."""
        self.world()
        old = self.report(environment_id=self.environment_id, project_id=self.project_id)
        self.db.session.rollback()      # end the read transaction: the ALTER needs the table lock
        with self.db.engine.begin() as conn:
            conn.execute(text(M217_KIND_SQL))
        self.assert_218_shape()
        with self.db.engine.connect() as conn:
            self.assertEqual(conn.execute(text(f'SELECT kind FROM {TABLE} WHERE id = :id'), {'id': old}).scalar(),
                             'environment')
            self.assertEqual(conn.execute(text(
                "SELECT COUNT(*) FROM pg_attribute WHERE attrelid = to_regclass(:t) AND attname = 'kind' "
                "AND NOT attisdropped"), {'t': TABLE}).scalar(), 1)

    def test_a_pod_of_the_previous_release_still_inserts(self):
        """The old code names neither `kind` nor the new columns: its insert takes the default."""
        self.world()
        with self.db.engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO n_scan_report (report_no, environment_id, project_id, status, requested_at) "
                "VALUES ('SR-OLD-1', :e, :p, 'queued', now())"), {'e': self.environment_id, 'p': self.project_id})
            self.assertEqual(conn.execute(text("SELECT kind FROM n_scan_report WHERE report_no = 'SR-OLD-1'")).scalar(),
                             'environment')


class PortfolioRowTestCase(_Base):

    def test_a_portfolio_row_has_no_environment_and_no_project(self):
        from models.native import NativeScanReport
        self.world()
        scope = {'project_ids': [self.project_id], 'names': {str(self.project_id): 'r8-project'}}
        row_id = self.report(kind=NativeScanReport.KIND_PORTFOLIO, product_type_id=self.portfolio_id, scope_json=scope)
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReport, row_id)
        self.assertEqual((stored.kind, stored.environment_id, stored.project_id), ('portfolio', None, None))
        self.assertEqual(stored.scope_json, scope)
        self.assertEqual(stored.portfolio.name, 'r8-portfolio')
        self.assertIsNone(stored.environment)
        self.assertIsNone(stored.project)

    def test_an_environment_report_takes_the_kind_default(self):
        from models.native import NativeScanReport
        self.world()
        row_id = self.report(environment_id=self.environment_id, project_id=self.project_id)
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReport, row_id)
        self.assertEqual((stored.kind, stored.product_type_id, stored.scope_json), ('environment', None, None))
        self.assertEqual(NativeScanReport.KINDS, ('environment', 'delta', 'project', 'portfolio'))


class NullFailsClosedTestCase(_Base):
    """A report with a NULL environment or project, read by the RPT-01 code. Since RPT-08 part 4 a portfolio report
    has its own rule (`scan_report_access`): an owner of only some of the projects it covers reaches it nowhere, an
    owner of all of them does, admin and sec_admin always (the full matrix is `test_rpt_08_portfolio_routes.py`)."""

    def setUp(self):
        super().setUp()
        self.world()
        from models.native import NativeProject
        other = NativeProject(name='r8-other', prod_type_id=self.portfolio_id)      # r8-owner holds no grant on it
        self.db.session.add(other)
        self.db.session.commit()
        self.other_project_id = other.id
        self.portfolio_report = self.report(
            kind='portfolio', product_type_id=self.portfolio_id, status='ready', pdf_data=PDF,
            pdf_sha256=hashlib.sha256(PDF).hexdigest(), size_bytes=len(PDF),
            scope_json={'project_ids': [self.project_id, self.other_project_id]})
        self.project_report = self.report(kind='project', project_id=self.project_id, status='ready', pdf_data=PDF,
                                          pdf_sha256=hashlib.sha256(PDF).hexdigest(), size_bytes=len(PDF))

    def test_an_owner_of_some_covered_projects_reaches_a_portfolio_report_on_no_endpoint(self):
        client = self.client_as('r8-owner')       # owns one of the two projects the report covers
        for suffix in ('/', '/status', '/download', '/preview'):
            with self.subTest(suffix=suffix):
                response = client.get(f'/reports/scan/{self.portfolio_report}{suffix}')
                self.assertEqual(response.status_code, 404)        # review 088: as a missing report

    def test_an_owner_of_every_covered_project_reaches_it(self):
        covered = self.ready_portfolio_report()           # covers r8-project only
        client = self.client_as('r8-owner')
        self.assertEqual(client.get(f'/reports/scan/{covered}/').status_code, 200)
        self.assertEqual(client.get(f'/reports/scan/{covered}/download').status_code, 200)

    def test_the_list_of_an_owner_leaves_the_portfolio_row_out(self):
        body = self.client_as('r8-owner').get('/reports/scan/').get_data(as_text=True)
        self.assertNotIn(f'data-scan-report-row="{self.portfolio_report}"', body)
        self.assertIn(f'data-scan-report-row="{self.project_report}"', body)

    def test_admin_and_sec_admin_see_the_row_without_a_project(self):
        for uid in ('r8-admin', 'r8-secadmin'):
            with self.subTest(user=uid):
                client = self.client_as(uid)
                listing = client.get('/reports/scan/')
                self.assertEqual(listing.status_code, 200)
                self.assertIn(f'data-scan-report-row="{self.portfolio_report}"', listing.get_data(as_text=True))
                detail = client.get(f'/reports/scan/{self.portfolio_report}/')
                self.assertEqual(detail.status_code, 200)
                self.assertIn('r8-portfolio', detail.get_data(as_text=True))
                self.assertEqual(client.get(f'/reports/scan/{self.portfolio_report}/status').status_code, 200)
                self.assertEqual(client.get(f'/reports/scan/{self.portfolio_report}/download').status_code, 200)
                self.assertEqual(client.get(f'/reports/scan/{self.project_report}/').status_code, 200)

    def test_generate_again_for_a_portfolio_row_goes_to_the_portfolio_form(self):
        body = self.client_as('r8-admin').get(f'/reports/scan/{self.portfolio_report}/').get_data(as_text=True)
        self.assertIn('data-scan-report-regenerate="portfolio"', body)
        self.assertIn(f'action="/reports/scan/portfolio/{self.portfolio_id}/new"', body)
        self.assertNotIn('name="environment_id"', body)

    def test_verify_renders_for_a_portfolio_report_and_names_no_project(self):
        from models.native import NativeScanReport
        number = self.db.session.get(NativeScanReport, self.portfolio_report).report_no
        for uid in ('r8-owner', 'r8-admin'):
            with self.subTest(user=uid):
                response = self.client_as(uid).post('/reports/scan/verify', data={
                    'report_no': number, 'sha256': hashlib.sha256(PDF).hexdigest()})
                body = response.get_data(as_text=True)
                self.assertEqual(response.status_code, 200)
                self.assertIn('data-status-band="scan-report-verify-match"', body)
                self.assertNotIn('r8-project', body)
                self.assertNotIn('r8-other', body)

    def test_the_sweep_renders_a_portfolio_row_whose_portfolio_exists(self):
        from models.native import NativeScanReport
        from services import scan_report_jobs
        queued = self.report(kind='portfolio', product_type_id=self.portfolio_id, status='queued')
        self.assertEqual(scan_report_jobs.process_report(queued, 'r8-worker:1'), 'ready')
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReport, queued)
        self.assertEqual(stored.status, 'ready')
        self.assertTrue(stored.pdf_sha256)

    def test_the_sweep_ends_a_row_without_its_root_with_a_refusal(self):
        """No portfolio (or no project) left to report on: a permanent failure with a stored reason, through the
        `ScanReportError` refusal; never a retry and never an AttributeError."""
        from models.native import NativeScanReport
        from services import scan_report_jobs
        for fields in ({'kind': 'portfolio', 'product_type_id': None},
                       {'kind': 'project', 'project_id': None},
                       {'kind': 'portfolio', 'product_type_id': self.portfolio_id,
                        'scope_json': {'project_ids': [self.project_id], 'environment_ids': [987654]}}):
            with self.subTest(fields=fields):
                queued = self.report(status='queued', **fields)
                self.assertEqual(scan_report_jobs.process_report(queued, 'r8-worker:1'), 'failed')
                self.db.session.expire_all()
                stored = self.db.session.get(NativeScanReport, queued)
                self.assertEqual((stored.status, stored.attempts), ('failed', 1))
                self.assertIsNone(stored.pdf_data)
                self.assertTrue(stored.error)
                self.assertTrue(stored.error_i18n)

if __name__ == '__main__':
    unittest.main()
