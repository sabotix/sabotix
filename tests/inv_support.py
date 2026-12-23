"""INV-01 part 2 / INV-02 route tests: the users and clients they share (SBOM-01's two projects plus accounts with each
kind of access). Not a test module.

- `s01_admin`        administrator (the SBOM-01 fixture user);
- `inv_secadmin`     sec_admin;
- `inv_dev`          a `developer` grant on project one only;
- `inv_viewer`       a `viewer` grant on project one only;
- `inv_plain`        no grant at all (the baseline: viewer on every project, a grant on none).
"""
from sqlalchemy import text

from tests.inventory_match_support import InventoryBase

USERS = (('inv_secadmin', 'sec_admin', None), ('inv_dev', 'user', 'developer'), ('inv_viewer', 'user', 'viewer'),
         ('inv_plain', 'user', None))


class InvUsersBase(InventoryBase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.app.app_context():
            from models import NativeAppUser, User, db
            from models.native import NativeProjectMember
            for uid, role, level in USERS:
                user = User(id=uid, name=uid, email=f'{uid}@test.com')
                user.role = role
                db.session.add(user)
                db.session.add(NativeAppUser(email=user.email, first_name=uid, last_name='', username=uid))
                if level:
                    db.session.add(NativeProjectMember(product_id=cls.project1, user_id=uid, access_level=level))
            db.session.commit()
            db.session.remove()

    def client_as(self, user_id):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True
        return client

    def audit_rows(self, action):
        """[(user id, target type, target id, detail)] of the audit rows of `action`, oldest first."""
        rows = self.db.session.execute(
            text('SELECT user_id, target_type, target_id, detail FROM audit_log WHERE action = :a ORDER BY id'),
            {'a': action}).all()
        return [tuple(r) for r in rows]
