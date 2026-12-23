"""SBOM-01 phase 1: the fixtures `tests/test_inventory_match_service.py` and `tests/test_retro_inventory_matches.py` share
(two projects, three scanners, component lists, advisory rows, scanner findings). Not a test module."""
import os
import unittest
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import text

from tests import pg_support

KEY = 'INVENTORY_MATCH_FINDINGS_ENABLED'
DC = 'Dependency Check Scan'
TRIVY = 'Trivy Scan'
SBOM = 'CycloneDX SBOM'


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class InventoryBase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool
            user = User(id='s01_admin', name='s01_admin', email='s01_admin@test.com')
            user.role = 'admin'
            db.session.add(user)
            portfolio = NativeProduct(name='S01Portfolio')
            db.session.add(portfolio)
            db.session.flush()
            one = NativeProject(name='s01-one', prod_type_id=portfolio.id)
            two = NativeProject(name='s01-two', prod_type_id=portfolio.id)
            db.session.add_all([one, two])
            db.session.flush()
            env1 = NativeEnvironment(name='Main', product_id=one.id)
            env2 = NativeEnvironment(name='Main', product_id=two.id)
            db.session.add_all([env1, env2])
            tools = {}
            for name in (DC, TRIVY, SBOM):
                tool = NativeScanTool.query.filter_by(name=name).first() or NativeScanTool(name=name)
                db.session.add(tool)
                tools[name] = tool
            db.session.flush()
            cls.env1, cls.env2 = env1.id, env2.id
            cls.project1, cls.project2 = one.id, two.id
            cls.tools = {name: tool.id for name, tool in tools.items()}
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db, User
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            for table in ('retro_run_item', 'retro_run', 'n_finding_lifecycle_event', 'n_note',
                          'n_false_positive_finding', 'n_finding', 'n_scan_component', 'n_advisory_intel',
                          'n_vuln_intel'):
                conn.execute(text(f'DELETE FROM {table}'))
            conn.execute(text("DELETE FROM n_test WHERE title IS NULL OR title <> 'keep'"))
            conn.execute(text('DELETE FROM system_setting WHERE key = :k'), {'k': KEY})
        self.admin = db.session.get(User, 's01_admin')
        from services import inventory_match_service as inv
        self.inv = inv

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures -----------------------------------------------------------------------------------------------------

    def scan(self, components, env=None, scan_date=None, title='stream', tool=DC):
        """A test of `tool`'s stream holding `components` [(ecosystem, namespace, name, version)] as its inventory."""
        from models.native import NativeTest
        from services.scan_component_service import store_scan_components
        test = NativeTest(environment_id=env or self.env1, scan_tool_id=self.tools[tool], title=title,
                          scan_date=scan_date or date.today())
        self.db.session.add(test)
        self.db.session.flush()
        store_scan_components(self.db.session, test.id, 1, components)
        self.db.session.commit()
        return test

    def advisory(self, advisory_id, cve, ecosystem, package, rng='== 1.0.0', fixed=None, source='osv',
                 created_at=None, summary='A flaw', affected_versions=None):
        from models.native import NativeAdvisoryIntel
        row = NativeAdvisoryIntel(advisory_id=advisory_id, cve=cve, ecosystem=ecosystem, package_name=package,
                                  vulnerable_version_range=rng, first_patched_version=fixed, summary=summary,
                                  advisory_url=None, source=source, affected_versions=affected_versions)
        if created_at is not None:
            row.created_at = created_at
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def scanner_finding(self, cve, name, version, env=None, tool=DC, title='report', **flags):
        """A finding of the environment's own scanner (no derived kind)."""
        from models.native import NativeFinding, NativeTest
        test = (self.db.session.query(NativeTest)
                .filter_by(environment_id=env or self.env1, scan_tool_id=self.tools[tool], title=title).first())
        if test is None:
            test = NativeTest(environment_id=env or self.env1, scan_tool_id=self.tools[tool], title=title,
                              scan_date=date.today())
            self.db.session.add(test)
            self.db.session.flush()
        values = dict(test_id=test.id, title=f'{cve} in {name}', severity='High', cve=cve, component_name=name,
                      component_version=version, active=True, date=date.today(), tags=['sca'],
                      hash_code=f'{cve}|{name}|{version}|{test.id}')
        values.update(flags)
        finding = NativeFinding(**values)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def targets(self, **kwargs):
        return self.inv.evaluate(self.db.session, **kwargs)['targets']

    def only(self, **kwargs):
        targets = list(self.targets(**kwargs).values())
        self.assertEqual(len(targets), 1, targets)
        return targets[0]
