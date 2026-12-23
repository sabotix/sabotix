"""
Unit tests for services/migration_service.py::_migrate_060_backfill_pm_tc_to_rbac

Covers:
- Product with PM gets 'owner' access in NativeProductMember
- Product with TC gets 'developer' access in NativeProductMember
- Product with both PM & TC pointing to same person gets 'owner' (highest)
- Existing higher grant is not downgraded (e.g. maintainer -> developer)
- Existing lower grant is upgraded (e.g. developer -> owner)
- Unmatched NativeAppUser email is skipped gracefully without raising
- Migration is idempotent (running twice produces same state without errors or duplicate rows)
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class Migration060TestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _create_user(self, user_id, email, username="testuser", role="developer"):
        from models.dashboard import User
        u = User(id=user_id, name=username, email=email)
        u.role = role
        self.db.session.add(u)
        self.db.session.flush()
        return u

    def _create_app_user(self, username, email):
        from models.native import NativeAppUser
        au = NativeAppUser(username=username, email=email)
        self.db.session.add(au)
        self.db.session.flush()
        return au

    def _create_product(self, name, pm_id=None, tc_id=None):
        from models.native import NativeProduct, NativeProject
        pt = self.db.session.query(NativeProduct).first()
        if not pt:
            pt = NativeProduct(name="DefaultType")
            self.db.session.add(pt)
            self.db.session.flush()
        prod = NativeProject(
            name=name,
            prod_type_id=pt.id,
            product_manager_id=pm_id,
            technical_contact_id=tc_id,
        )
        self.db.session.add(prod)
        self.db.session.flush()
        return prod

    def test_product_with_only_pm_gets_owner_grant(self):
        from services.migration_service import _migrate_060_backfill_pm_tc_to_rbac
        from models.native import NativeProjectMember

        dash_user = self._create_user("pm-sub-1", "pm1@example.com", "pm1")
        app_user = self._create_app_user("pm1", "pm1@example.com")
        product = self._create_product("Prod-PM-Only", pm_id=app_user.id)
        self.db.session.commit()

        _migrate_060_backfill_pm_tc_to_rbac(self.app)

        member = self.db.session.query(NativeProjectMember).filter_by(
            product_id=product.id, user_id=dash_user.id
        ).first()
        self.assertIsNotNone(member)
        self.assertEqual(member.access_level, "owner")

    def test_product_with_only_tc_gets_developer_grant(self):
        from services.migration_service import _migrate_060_backfill_pm_tc_to_rbac
        from models.native import NativeProjectMember

        dash_user = self._create_user("tc-sub-1", "tc1@example.com", "tc1")
        app_user = self._create_app_user("tc1", "tc1@example.com")
        product = self._create_product("Prod-TC-Only", tc_id=app_user.id)
        self.db.session.commit()

        _migrate_060_backfill_pm_tc_to_rbac(self.app)

        member = self.db.session.query(NativeProjectMember).filter_by(
            product_id=product.id, user_id=dash_user.id
        ).first()
        self.assertIsNotNone(member)
        self.assertEqual(member.access_level, "developer")

    def test_product_with_both_pm_and_tc_same_person_gets_owner(self):
        from services.migration_service import _migrate_060_backfill_pm_tc_to_rbac
        from models.native import NativeProjectMember

        dash_user = self._create_user("both-sub-1", "both@example.com", "both1")
        app_user = self._create_app_user("both1", "both@example.com")
        product = self._create_product("Prod-Both-Same", pm_id=app_user.id, tc_id=app_user.id)
        self.db.session.commit()

        _migrate_060_backfill_pm_tc_to_rbac(self.app)

        members = self.db.session.query(NativeProjectMember).filter_by(
            product_id=product.id, user_id=dash_user.id
        ).all()
        self.assertEqual(len(members), 1)
        self.assertEqual(members[0].access_level, "owner")

    def test_existing_higher_grant_is_not_downgraded(self):
        from services.migration_service import _migrate_060_backfill_pm_tc_to_rbac
        from models.native import NativeProjectMember

        dash_user = self._create_user("maint-sub-1", "maint@example.com", "maint1")
        app_user = self._create_app_user("maint1", "maint@example.com")
        product = self._create_product("Prod-Existing-Higher", tc_id=app_user.id)

        # Existing grant: maintainer (higher than TC developer)
        self.db.session.add(NativeProjectMember(
            product_id=product.id,
            user_id=dash_user.id,
            access_level="maintainer",
            granted_by="admin",
        ))
        self.db.session.commit()

        _migrate_060_backfill_pm_tc_to_rbac(self.app)

        member = self.db.session.query(NativeProjectMember).filter_by(
            product_id=product.id, user_id=dash_user.id
        ).first()
        self.assertIsNotNone(member)
        self.assertEqual(member.access_level, "maintainer")

    def test_existing_lower_grant_is_upgraded(self):
        from services.migration_service import _migrate_060_backfill_pm_tc_to_rbac
        from models.native import NativeProjectMember

        dash_user = self._create_user("viewer-sub-1", "viewer@example.com", "viewer1")
        app_user = self._create_app_user("viewer1", "viewer@example.com")
        product = self._create_product("Prod-Existing-Lower", pm_id=app_user.id)

        # Existing grant: viewer (lower than PM owner)
        self.db.session.add(NativeProjectMember(
            product_id=product.id,
            user_id=dash_user.id,
            access_level="viewer",
            granted_by="admin",
        ))
        self.db.session.commit()

        _migrate_060_backfill_pm_tc_to_rbac(self.app)

        member = self.db.session.query(NativeProjectMember).filter_by(
            product_id=product.id, user_id=dash_user.id
        ).first()
        self.assertIsNotNone(member)
        self.assertEqual(member.access_level, "owner")

    def test_unmatched_email_is_skipped_without_raising(self):
        from services.migration_service import _migrate_060_backfill_pm_tc_to_rbac
        from models.native import NativeProjectMember

        app_user = self._create_app_user("orphan", "orphan@legacy-external.org")
        product = self._create_product("Prod-Orphan", pm_id=app_user.id)
        self.db.session.commit()

        # Should not raise exception
        _migrate_060_backfill_pm_tc_to_rbac(self.app)

        member_count = self.db.session.query(NativeProjectMember).filter_by(
            product_id=product.id
        ).count()
        self.assertEqual(member_count, 0)

    def test_migration_is_idempotent(self):
        from services.migration_service import _migrate_060_backfill_pm_tc_to_rbac
        from models.native import NativeProjectMember

        dash_user = self._create_user("idem-sub-1", "idem@example.com", "idem1")
        app_user = self._create_app_user("idem1", "idem@example.com")
        product = self._create_product("Prod-Idempotent", pm_id=app_user.id)
        self.db.session.commit()

        # First run
        _migrate_060_backfill_pm_tc_to_rbac(self.app)
        member1 = self.db.session.query(NativeProjectMember).filter_by(
            product_id=product.id, user_id=dash_user.id
        ).first()
        self.assertIsNotNone(member1)
        self.assertEqual(member1.access_level, "owner")

        # Second run
        _migrate_060_backfill_pm_tc_to_rbac(self.app)
        members = self.db.session.query(NativeProjectMember).filter_by(
            product_id=product.id, user_id=dash_user.id
        ).all()
        self.assertEqual(len(members), 1)
        self.assertEqual(members[0].access_level, "owner")


if __name__ == "__main__":
    unittest.main()
