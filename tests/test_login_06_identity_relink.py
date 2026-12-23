"""LOGIN-06: a known e-mail with a new Keycloak subject keeps its row (internal plan LOGIN-06).

Before: the callback set `user.id = sub`. With any row referring to the user (every earlier sign-in leaves an
`audit_log` row) PostgreSQL refused the primary-key update and the person got a 500; without one the row moved to the
new id and the rows stored without a foreign key (memberships, notification preferences) stayed behind on the old one.
The Keycloak sync added a second row with the same e-mail and failed for everyone.

Now: the id never changes, the new subject is recorded in `dashboard_user.keycloak_subject`, a WARNING and a
`login_subject_changed` audit row (SIEM 1017) say so, and the admin API is called with `User.keycloak_id`.
The shape matrix (`tests/test_login_shapes.py`) has the same case once per deployment shape.
LOGIN-08 step 2: the relink needs an e-mail Keycloak marks as verified, so these tokens and accounts carry it; the
unverified case is refused (tests/test_login_08_f1_unverified_relink.py).
"""
import os
import sys
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import text

from tests.test_login_shapes import _Shape, _token

EMAIL = "returning@example.com"


class _Relink(_Shape):

    def user(self, uid="old-sub", email=EMAIL, role="user", name="Returning Person"):
        from models import User, db
        u = User(uid, name, email)
        u.role = role
        db.session.add(u)
        db.session.commit()
        return u

    def subject_rows(self):
        from models import db
        from models.dashboard import AuditLog
        db.session.expire_all()
        return db.session.query(AuditLog).filter_by(action="login_subject_changed").order_by(AuditLog.id).all()

    def users(self):
        from models import db
        return db.session.execute(text(
            "SELECT id, email, keycloak_subject FROM dashboard_user ORDER BY id")).fetchall()


class CallbackRelinkTestCase(_Relink):

    def test_referencing_rows_stay_with_the_person_and_the_sign_in_works(self):
        """The regression: an audit row, a hint, an auto-RA rule (the three foreign keys) and a membership and a
        notification preference (no foreign key) all point at the old id; before the fix this was a 500."""
        from models import User, db
        from models.dashboard import AuditLog, AutoRiskAcceptanceRule, UserHint
        from models.native import NativeProduct, NativeProject, NativeProjectMember, NativeUserNotificationPref
        from datetime import datetime
        self.user()
        product = NativeProduct(name="Relink Portfolio")
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name="relink-project", prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        db.session.add_all([
            AuditLog(user_id="old-sub", user_name="Returning Person", user_email=EMAIL, user_role="user",
                     actor_type="human", action="login"),
            UserHint(user_id="old-sub", hint_key="k", shown_at=datetime(2026, 10, 1), dismissed=False),
            AutoRiskAcceptanceRule(rule_name="r", created_by_id="old-sub"),
            NativeProjectMember(product_id=project.id, user_id="old-sub", access_level="developer"),
            NativeUserNotificationPref(user_id="old-sub", level="disabled"),
        ])
        db.session.commit()

        with self.assertLogs("services.user_identity", level="WARNING") as logs:
            location = self.callback(_token(EMAIL, sub="new-sub", email_verified=True, groups=["/product-owner"]))
        self.assertFalse(location.startswith("https://sign-in.example"), location)
        self.assertEqual(self.signed_in_user_id(), "old-sub")
        self.assertEqual(self.users(), [("old-sub", EMAIL, "new-sub")])
        self.assertIn("old-sub -> new-sub", logs.output[0])
        for table in ("audit_log", "dashboard_user_hint", "auto_risk_acceptance_rule", "n_product_member",
                      "n_user_notification_pref"):
            column = "created_by_id" if table == "auto_risk_acceptance_rule" else "user_id"
            # KC-03 follow-up: the sign-in that changes the role (user -> po here) writes a system-actor
            # `role_change` row, which has no user_id of its own; the person's rows are the ones checked.
            where = " WHERE actor_type = 'human'" if table == "audit_log" else ""
            ids = {r[0] for r in db.session.execute(text(f"SELECT {column} FROM {table}{where}")).fetchall()}
            self.assertEqual(ids, {"old-sub"}, table)
        role_rows = db.session.execute(text(
            "SELECT target_id, actor_type FROM audit_log WHERE action = 'role_change'")).fetchall()
        self.assertEqual([tuple(r) for r in role_rows], [("old-sub", "system")])

        rows = self.subject_rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.user_id, row.target_type, row.target_id, row.actor_type), ("old-sub", "user", "old-sub",
                                                                                        "human"))
        self.assertIn(EMAIL, row.detail)
        self.assertIn("from old-sub to new-sub", row.detail)
        self.assertNotIn("fake-id-token", row.detail)
        self.assertEqual(db.session.get(User, "old-sub").role, "po")

        # The link is recorded: the next sign-in with the same subject is an ordinary one.
        self.client.post("/auth/logout")
        self.callback(_token(EMAIL, sub="new-sub", email_verified=True))
        self.assertEqual(self.signed_in_user_id(), "old-sub")
        self.assertEqual(len(self.subject_rows()), 1)

    def test_a_returning_person_without_referencing_rows_keeps_the_id_too(self):
        self.user()
        self.callback(_token(EMAIL, sub="new-sub", email_verified=True))
        self.assertEqual(self.signed_in_user_id(), "old-sub")
        self.assertEqual(self.users(), [("old-sub", EMAIL, "new-sub")])

    def test_another_row_holding_the_new_subject_as_its_id_does_not_collide(self):
        """Before: UniqueViolation on dashboard_user_pkey, a 500. The e-mail decides."""
        self.user()
        self.user(uid="new-sub", email="someone-else@example.com", name="Other")
        self.callback(_token(EMAIL, sub="new-sub", email_verified=True))
        self.assertEqual(self.signed_in_user_id(), "old-sub")
        self.assertEqual(self.users(), [("new-sub", "someone-else@example.com", None),
                                        ("old-sub", EMAIL, "new-sub")])

    def test_back_to_the_original_subject_clears_the_link(self):
        self.user()
        self.callback(_token(EMAIL, sub="new-sub", email_verified=True))
        self.client.post("/auth/logout")
        self.callback(_token(EMAIL, sub="old-sub", email_verified=True))
        self.assertEqual(self.users(), [("old-sub", EMAIL, None)])
        self.assertEqual(len(self.subject_rows()), 2)

    def test_an_email_changed_in_keycloak_finds_the_row_by_its_recorded_subject(self):
        self.user()
        self.callback(_token(EMAIL, sub="new-sub", email_verified=True))
        self.client.post("/auth/logout")
        self.callback(_token("renamed@example.com", sub="new-sub", email_verified=True))   # review 086 A1: verified
        self.assertEqual(self.signed_in_user_id(), "old-sub")
        self.assertEqual(self.users(), [("old-sub", "renamed@example.com", "new-sub")])

    def test_the_old_account_signing_in_with_another_email_does_not_take_the_row_back(self):
        """The old Keycloak account still exists under another address: its subject is the row's id, but the row is
        linked elsewhere now, so it is a new person with a fresh local id."""
        self.user()
        self.callback(_token(EMAIL, sub="new-sub", email_verified=True))
        self.client.post("/auth/logout")
        self.callback(_token("old-account@example.com", sub="old-sub"))
        rows = self.users()
        self.assertEqual(len(rows), 2)
        self.assertIn(("old-sub", EMAIL, "new-sub"), rows)
        other = next(r for r in rows if r[1] == "old-account@example.com")
        self.assertNotEqual(other[0], "old-sub")
        self.assertEqual(other[2], "old-sub")
        self.assertEqual(self.signed_in_user_id(), other[0])

    def test_a_deactivated_person_with_a_new_subject_is_still_signed_out_of_keycloak(self):
        from models import db
        from models.dashboard import AuditLog
        self.user(role="deactivated")
        for _attempt in range(2):
            location = self.callback(_token(EMAIL, sub="new-sub", email_verified=True))
            self.assert_end_session(location)
            self.assertIsNone(self.signed_in_user_id())
            self.assertEqual(self.notice(), {"state": "deactivated"})
            self.page()
        self.assertEqual(self.users(), [("old-sub", EMAIL, None)], "nothing recorded for a refused person")
        self.assertEqual(len(self.subject_rows()), 2, "every refused attempt says it again")
        self.assertIn("refused sign-in, not recorded", self.subject_rows()[0].detail)
        self.assertEqual(db.session.query(AuditLog).filter_by(action="login_blocked").count(), 2)


class SyncRelinkTestCase(_Relink):

    def service(self, accounts, groups):
        from services.keycloak_service import KeycloakService
        kc = KeycloakService(MagicMock())
        kc.get_all_users = MagicMock(return_value=accounts)
        kc.get_user_groups = MagicMock(side_effect=lambda kc_id: groups.get(kc_id, []))
        return kc

    def test_a_recreated_account_is_linked_and_the_rest_of_the_run_is_kept(self):
        """Before: a second row with the same e-mail, UniqueViolation in the loop's autoflush, nobody synced."""
        from models import db, User
        self.user()
        kc = self.service(
            [{"id": "new-sub", "email": EMAIL, "firstName": "Returning", "emailVerified": True},
             {"id": "kc-other", "email": "other@example.com", "firstName": "Other"}],
            {"new-sub": [{"name": "admin", "path": "/admin"}],
             "kc-other": [{"name": "product-owner", "path": "/product-owner"}]})
        with self.assertLogs("services.user_identity", level="WARNING"):
            kc.sync_local_users(db.session)
        self.assertEqual(self.users(), [("kc-other", "other@example.com", None), ("old-sub", EMAIL, "new-sub")])
        self.assertEqual(db.session.get(User, "old-sub").role, "admin")
        self.assertEqual(db.session.get(User, "kc-other").role, "po")
        rows = self.subject_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0].actor_type, rows[0].user_name, rows[0].user_id), ("system", "keycloak_sync_job",
                                                                                    None))
        self.assertIn("Keycloak sync", rows[0].detail)

        # A second run changes nothing and writes nothing.
        kc.sync_local_users(db.session)
        self.assertEqual(len(self.subject_rows()), 1)

    def test_the_old_account_under_another_email_no_longer_sets_the_role(self):
        from models import db, User
        u = self.user()
        u.keycloak_subject = "new-sub"
        u.role = "admin"
        db.session.commit()
        kc = self.service(
            [{"id": "old-sub", "email": "old-account@example.com", "firstName": "Old"},
             {"id": "new-sub", "email": EMAIL, "firstName": "Returning"}],
            {"old-sub": [], "new-sub": [{"name": "admin", "path": "/admin"}]})
        kc.sync_local_users(db.session)
        self.assertEqual(db.session.get(User, "old-sub").role, "admin")
        rows = self.users()
        self.assertIn(("old-sub", EMAIL, "new-sub"), rows)
        other = next(r for r in rows if r[1] == "old-account@example.com")
        self.assertEqual(other[2], "old-sub")
        self.assertEqual(self.subject_rows(), [])


class AdminApiUsesTheLinkTestCase(_Relink):

    def sign_in_admin(self):
        from models import User, db
        admin = User("kc-admin", "Admin", "admin@example.com")
        admin.role = "admin"
        db.session.add(admin)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = admin.id
            sess["_fresh"] = True

    def test_role_change_and_password_reset_go_to_the_linked_account(self):
        from models import db
        u = self.user()
        u.keycloak_subject = "new-sub"
        db.session.commit()
        self.sign_in_admin()
        self.keycloak.set_user_role.return_value = (True, "ok")
        self.client.post("/config/users/old-sub/role", data={"role": "po"})
        self.keycloak.set_user_role.assert_called_once()
        call = self.keycloak.set_user_role.call_args
        self.assertEqual(call.args, ("new-sub", "po"))
        self.assertEqual(call.kwargs["user_email"], EMAIL)
        # KC-NEST round 2: the admin who asked is passed on for the audit row of an unconfirmed change.
        self.assertEqual(call.kwargs["actor"].user_id, "kc-admin")
        self.keycloak.reset_user_password.return_value = "Temp-Pass-sample"
        self.client.post("/config/users/old-sub/reset-password", data={})
        self.assertEqual(self.keycloak.reset_user_password.call_args.args[0], "new-sub")

    def test_find_by_subject_follows_the_link_not_the_old_id(self):
        """KC-01's onboarding check (409: "already a user here") and the sign-in's fallback use this."""
        from models import db
        from services.user_identity import find_by_subject
        u = self.user()
        u.keycloak_subject = "new-sub"
        db.session.commit()
        self.assertEqual(find_by_subject(db.session, "new-sub").id, "old-sub")
        self.assertIsNone(find_by_subject(db.session, "old-sub"), "the old id is not this account's link any more")
        self.assertIsNone(find_by_subject(db.session, ""))


class EventAndMigrationTestCase(_Relink):

    def test_siem_event_id_and_audit_icon(self):
        from pathlib import Path
        from services.siem_service import AUDIT_EVENT_IDS
        self.assertEqual(AUDIT_EVENT_IDS["login_subject_changed"], "1017")
        self.assertEqual(len(set(AUDIT_EVENT_IDS.values())), len(AUDIT_EVENT_IDS), "event ids are unique")
        root = Path(__file__).resolve().parent.parent
        self.assertIn("'login_subject_changed': 'key-round'", (root / "templates" / "audit.html").read_text())
        self.assertIn('id="key-round"', (root / "static" / "icons" / "lucide.svg").read_text())

    def test_migration_213_twice_and_without_a_lock_when_done(self):
        from models import db
        from services.migration_service import _migrate_213_dashboard_user_keycloak_subject as migrate

        def column():
            with db.engine.connect() as conn:
                return conn.execute(text(
                    "SELECT data_type, character_maximum_length, is_nullable FROM information_schema.columns "
                    "WHERE table_schema = current_schema() AND table_name = 'dashboard_user' "
                    "AND column_name = 'keycloak_subject'")).fetchone()

        db.session.remove()
        self.assertEqual(tuple(column()), ("character varying", 100, "YES"))
        with db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE dashboard_user DROP COLUMN keycloak_subject"))
        self.assertIsNone(column())
        for _ in range(2):
            migrate(self.app)
            self.assertEqual(tuple(column()), ("character varying", 100, "YES"))
        # A reader holds ACCESS SHARE on the table; a run that finds the column must not queue behind it.
        reader = db.engine.connect()
        try:
            trans = reader.begin()
            reader.execute(text("SELECT count(*) FROM dashboard_user"))
            migrate(self.app)
            trans.rollback()
        finally:
            reader.close()
