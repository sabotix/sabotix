"""Shared fixtures of the CIH-01 tests: two projects, three scanners, an admin, a manager, a one-grant user and one
without a grant, and helpers that write imports and refusals the way the importer and the API hook leave them."""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support

TRIVY, DC, GITLEAKS, ZAP = 'Trivy Scan', 'Dependency Check Scan', 'Gitleaks Scan', 'ZAP Scan'


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class CihBase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import NativeAppUser, User, db
            from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeProjectMember,
                                       NativeScanTool)
            for user_id, role in (('cih_admin', 'admin'), ('cih_manager', 'manager'), ('cih_owner', 'user'),
                                  ('cih_nogrant', 'user')):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.com')
                user.role = role
                db.session.add(user)
                db.session.add(NativeAppUser(email=user.email, first_name=user_id, last_name='', username=user_id))
            portfolio = NativeProduct(name='CihPortfolio')
            db.session.add(portfolio)
            db.session.flush()
            one = NativeProject(name='cih-one', prod_type_id=portfolio.id)
            two = NativeProject(name='cih-two', prod_type_id=portfolio.id)
            db.session.add_all([one, two])
            db.session.flush()
            env1 = NativeEnvironment(name='Main', product_id=one.id)
            env1b = NativeEnvironment(name='Staging', product_id=one.id)
            env2 = NativeEnvironment(name='Main', product_id=two.id)
            db.session.add_all([env1, env1b, env2])
            db.session.add(NativeProjectMember(product_id=one.id, user_id='cih_owner', access_level='owner'))
            tools = {}
            for name, aliases in ((TRIVY, ['Trivy']), (DC, []), (GITLEAKS, []), (ZAP, [])):
                tool = NativeScanTool.query.filter_by(name=name).first() or NativeScanTool(name=name,
                                                                                         aliases=aliases)
                if aliases:
                    tool.aliases = aliases
                db.session.add(tool)
                tools[name] = tool
            db.session.flush()
            cls.project1, cls.project2 = one.id, two.id
            cls.env1, cls.env1b, cls.env2 = env1.id, env1b.id, env2.id
            cls.tools = {name: tool.id for name, tool in tools.items()}
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            for table in ('n_test_import', 'n_test', 'n_upload_rejection'):
                conn.execute(text(f'DELETE FROM {table}'))
        self.serial = 0

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def client(self, user_id):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True
        return client

    # -- fixtures --------------------------------------------------------------------------------------------------

    def imported(self, tool, days_ago, status='ok', env=None, title=None, hours_ago=0, scan_metadata=None):
        """One accepted-or-not import of `tool` into the environment, `days_ago` days (and hours) ago."""
        from models.native import NativeTest, NativeTestImport
        self.serial += 1
        test = NativeTest(environment_id=env or self.env1, scan_tool_id=self.tools[tool],
                          title=title or f'report-{self.serial}', scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        self.db.session.add(NativeTestImport(test_id=test.id, status=status, scan_metadata=scan_metadata,
                                             created=now() - timedelta(days=days_ago, hours=hours_ago)))
        self.db.session.commit()

    def refused(self, scan_type, days_ago=1, project=None, env=None, status=422, code='scan_validation', n=1,
                detail='report incomplete', token_prefix=None, product_name=None, project_name=None,
                environment=None):
        """One `n_upload_rejection` row as the API hook writes it; `project` None is an unresolved refusal."""
        from models.dashboard import UploadRejection
        at = now() - timedelta(days=days_ago)
        self.serial += 1
        self.db.session.add(UploadRejection(
            bucket_start=at.replace(minute=0, second=0, microsecond=0), fingerprint=f'{self.serial:064d}',
            first_at=at, last_at=at, occurrences=n, api_version='v3', endpoint='import', http_status=status,
            error_code=code, detail=detail, api_token_id=None, api_token_prefix=token_prefix,
            auth_presented=token_prefix is not None, product_name=product_name, project_name=project_name,
            environment=environment, scan_type=scan_type, project_id=project, environment_id=env))
        self.db.session.commit()

    def rows(self, **kwargs):
        from services import ci_upload_health_service as health
        return health.rows(self.db.session, **kwargs)

    def pair(self, rows, project, tool):
        found = [r for r in rows if r['project_id'] == project and r['scan_tool_id'] == self.tools[tool]]
        self.assertEqual(len(found), 1, found)
        return found[0]
