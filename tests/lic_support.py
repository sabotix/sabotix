"""LIC-01 part 2 fixtures: the users of `tests/inv_support.py` (admin, sec_admin, a developer and a viewer grant on project
one, a user with no grant) plus licence findings and policy rows. Not a test module.

A licence finding is what the Trivy parser writes: tags `['trivy', 'license']`, the title `<licence> license in
<package>`, the package and version in `component_name` / `component_version`, Trivy's own `license_category`, and the
licence name in `license_name` (a row imported before migration 249 has it NULL: `legacy=True`).
"""
import uuid
from datetime import date

from tests.inv_support import InvUsersBase
from tests.inventory_match_support import TRIVY

ADMIN, PLAIN, GRANTED = 's01_admin', 'inv_plain', 'inv_dev'


class LicBase(InvUsersBase):

    def setUp(self):
        super().setUp()
        from sqlalchemy import text
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM n_oss_licence_policy'))
            conn.execute(text("DELETE FROM audit_log WHERE action = 'oss_licence_packages_export'"))

    def policy(self, verdicts):
        """Policy rows from `{licence id: verdict}`; each row's note is `<licence id> note`."""
        from models.native import NativeOssLicencePolicy
        for licence_id, verdict in verdicts.items():
            self.db.session.add(NativeOssLicencePolicy(licence_id=licence_id, verdict=verdict,
                                                       note=f'{licence_id} note'))
        self.db.session.commit()

    def licence_finding(self, package, version, licence, *, env=None, category='forbidden', legacy=False,
                        active=True, tags=None, severity='Low', scan_day=None, title=None):
        from models.native import NativeFinding, NativeTest
        env = env or self.env1
        test = (self.db.session.query(NativeTest)
                .filter_by(environment_id=env, scan_tool_id=self.tools[TRIVY], title='trivy-licence').first())
        if test is None:
            test = NativeTest(environment_id=env, scan_tool_id=self.tools[TRIVY], title='trivy-licence',
                              scan_date=scan_day or date.today())
            self.db.session.add(test)
            self.db.session.flush()
        elif scan_day is not None:
            test.scan_date = scan_day
        finding = NativeFinding(
            test_id=test.id, title=title or f'{licence} license in {package}', severity=severity, active=active,
            date=date.today(), component_name=package, component_version=version,
            tags=['trivy', 'license'] if tags is None else tags, license_category=category,
            license_name=None if legacy else licence,
            hash_code=f'lic|{uuid.uuid4().hex}')
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def environment(self, name, project):
        """The id of `project`'s environment `name`, made when missing. Environments outlive a test (InventoryBase
        clears findings and tests, not environments) and their name is unique per project, so a second test asking for
        the same one gets it back."""
        from models.native import NativeEnvironment
        env = self.db.session.query(NativeEnvironment).filter_by(name=name, product_id=project).first()
        if env is None:
            env = NativeEnvironment(name=name, product_id=project)
            self.db.session.add(env)
            self.db.session.commit()
        return env.id
