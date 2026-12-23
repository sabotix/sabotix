"""
routes/config.py::config_products() -- deleting a product (action='delete')
raised a live 500 in production:

    AssertionError: Dependency rule on column 'n_finding.id' tried to
    blank-out primary key column 'n_false_positive_finding.finding_id'

Root cause: NativeFinding.false_positives (models/native.py) is a
back_populates relationship to NativeFalsePositiveFinding, a genuine mapped
association-object model (composite primary key: false_positive_id +
finding_id), not a plain secondary= table. Without cascade='all,
delete-orphan' (which every sibling relationship in the same file has --
notes, projects, tests, etc.), SQLAlchemy's default behavior when the
parent NativeFinding is deleted is to try to NULL out the child's foreign
key to "de-associate" it -- but that FK is also half of the composite
primary key, which can never be NULL, so the ORM raises instead of the DB.

Same missing-cascade class of bug also existed on NativeProduct.
notification_config / risk_approval_config (both nullable=False FKs on the
child side) -- fixed alongside false_positives.

Recurred again in production for a third set of tables: pending_notifications
(n_pending_notification), user_notification_prefs (n_user_notification_pref),
and sla_configs (sla_product_config) -- none of NativeProduct's FK-referencing
children get cascade for free, each one has to be added explicitly.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class ConfigProductsDeleteCascadeTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db, User
        self.db = _db

        from models.native import NativeAppUser, NativeProduct, NativeProject

        self.admin = User(id="admin", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        self.db.session.add(self.admin)
        self.db.session.flush()
        self.db.session.add(NativeAppUser(email="admin@test.com", first_name="Admin", last_name="", username="admin"))
        self.db.session.commit()

        pt = NativeProduct(name="Type A")
        self.db.session.add(pt); self.db.session.flush()
        self.prod = NativeProject(name="Prod A", prod_type_id=pt.id)
        self.db.session.add(self.prod); self.db.session.flush()
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login_as_admin(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    def _make_finding_with_false_positive_bundle(self):
        from models.native import (
            NativeEngagement, NativeEnvironment, NativeScanTool, NativeTest,
            NativeFinding, NativeFalsePositive, NativeFalsePositiveFinding,
        )
        proj = NativeEngagement(product_id=self.prod.id, name="Proj"); self.db.session.add(proj); self.db.session.flush()
        env = NativeEnvironment(project_id=proj.id, product_id=self.prod.id, name="dev"); self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan"); self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title="Finding", severity="High", date=date.today())
        self.db.session.add(finding); self.db.session.flush()

        fp = NativeFalsePositive(name="FP bundle", justification="known noise")
        self.db.session.add(fp); self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=finding.id))
        self.db.session.commit()
        return finding, fp

    def test_delete_product_with_false_positive_bundle_does_not_500(self):
        self._make_finding_with_false_positive_bundle()
        self._login_as_admin()

        resp = self.client.post("/config/products", data={"action": "delete", "id": str(self.prod.id)})

        self.assertEqual(resp.status_code, 302)
        from models.native import NativeProject
        self.assertIsNone(self.db.session.get(NativeProject, self.prod.id))

    def test_delete_product_removes_orphaned_false_positive_finding_row(self):
        finding, fp = self._make_finding_with_false_positive_bundle()
        # Read the ids before the delete, the way the other delete tests in this
        # repo do. The delete is now a bulk statement (lifecycle-23), so the
        # session is not told which rows went and reading `finding.id` afterwards
        # refreshes a row that is no longer there.
        fp_id, finding_id = fp.id, finding.id
        self._login_as_admin()

        self.client.post("/config/products", data={"action": "delete", "id": str(self.prod.id)})

        from models.native import NativeFalsePositiveFinding
        self.assertIsNone(
            self.db.session.get(NativeFalsePositiveFinding, {"false_positive_id": fp_id, "finding_id": finding_id})
        )

    def test_delete_product_with_notification_config_does_not_500(self):
        from models.native import NativeNotificationConfig
        self.db.session.add(NativeNotificationConfig(product_id=self.prod.id))
        self.db.session.commit()
        self._login_as_admin()

        resp = self.client.post("/config/products", data={"action": "delete", "id": str(self.prod.id)})

        self.assertEqual(resp.status_code, 302)
        from models.native import NativeProject
        self.assertIsNone(self.db.session.get(NativeProject, self.prod.id))

    def test_delete_product_with_risk_approval_config_does_not_500(self):
        from models.native import NativeRiskApprovalConfig
        self.db.session.add(NativeRiskApprovalConfig(product_id=self.prod.id))
        self.db.session.commit()
        self._login_as_admin()

        resp = self.client.post("/config/products", data={"action": "delete", "id": str(self.prod.id)})

        self.assertEqual(resp.status_code, 302)
        from models.native import NativeProject
        self.assertIsNone(self.db.session.get(NativeProject, self.prod.id))

    def test_delete_product_with_pending_notification_does_not_500(self):
        """Same missing-cascade class of bug, found live in production:
        NativeProduct.pending_notifications had no cascade, so deleting a
        product with an in-flight scan-notification batch (n_pending_notification)
        raised a ForeignKeyViolation instead of a clean delete."""
        from datetime import datetime, timedelta, timezone
        from models.native import NativePendingNotification
        self.db.session.add(NativePendingNotification(
            product_id=self.prod.id, test_import_ids_json=[1, 2],
            scheduled_send_at=datetime.now(timezone.utc) + timedelta(seconds=15)
        ))
        self.db.session.commit()
        self._login_as_admin()

        resp = self.client.post("/config/products", data={"action": "delete", "id": str(self.prod.id)})

        self.assertEqual(resp.status_code, 302)
        from models.native import NativeProject
        self.assertIsNone(self.db.session.get(NativeProject, self.prod.id))

    def test_delete_product_with_user_notification_pref_does_not_500(self):
        from models.native import NativeUserNotificationPref
        self.db.session.add(NativeUserNotificationPref(
            user_id=self.admin.id, product_id=self.prod.id, level='disabled'
        ))
        self.db.session.commit()
        self._login_as_admin()

        resp = self.client.post("/config/products", data={"action": "delete", "id": str(self.prod.id)})

        self.assertEqual(resp.status_code, 302)
        from models.native import NativeProject
        self.assertIsNone(self.db.session.get(NativeProject, self.prod.id))

    def test_delete_product_with_sla_product_config_does_not_500(self):
        from models.native import SLAProjectConfig
        self.db.session.add(SLAProjectConfig(product_id=self.prod.id, severity='Critical', days=7))
        self.db.session.commit()
        self._login_as_admin()

        resp = self.client.post("/config/products", data={"action": "delete", "id": str(self.prod.id)})

        self.assertEqual(resp.status_code, 302)
        from models.native import NativeProject
        self.assertIsNone(self.db.session.get(NativeProject, self.prod.id))

    def test_edit_rename_records_name_history(self):
        """Renaming a product must record the old name in
        NativeProjectNameHistory so a reimport sent with the old
        product_name still resolves to this product (see
        services/import_service.py's history fallback)."""
        from models.native import NativeProjectNameHistory
        self._login_as_admin()

        resp = self.client.post("/config/products", data={
            "action": "edit", "id": str(self.prod.id), "name": "Renamed Product",
        })
        self.assertEqual(resp.status_code, 302)

        self.db.session.refresh(self.prod)
        self.assertEqual(self.prod.name, "Renamed Product")
        hist = self.db.session.query(NativeProjectNameHistory).filter_by(product_id=self.prod.id).first()
        self.assertIsNotNone(hist)
        self.assertEqual(hist.old_name, "Prod A")

    def test_edit_without_name_change_does_not_record_history(self):
        from models.native import NativeProjectNameHistory
        self._login_as_admin()

        self.client.post("/config/products", data={
            "action": "edit", "id": str(self.prod.id), "name": "Prod A",
            "description": "updated description only",
        })

        count = self.db.session.query(NativeProjectNameHistory).filter_by(product_id=self.prod.id).count()
        self.assertEqual(count, 0)

    def test_delete_product_with_name_history_does_not_500(self):
        """Same missing-cascade risk as the other tables above -- verify
        name_history was wired with cascade='all, delete-orphan' too."""
        from models.native import NativeProjectNameHistory
        self.db.session.add(NativeProjectNameHistory(product_id=self.prod.id, old_name="Old Name"))
        self.db.session.commit()
        self._login_as_admin()

        resp = self.client.post("/config/products", data={"action": "delete", "id": str(self.prod.id)})

        self.assertEqual(resp.status_code, 302)
        from models.native import NativeProject
        self.assertIsNone(self.db.session.get(NativeProject, self.prod.id))


if __name__ == "__main__":
    unittest.main()
