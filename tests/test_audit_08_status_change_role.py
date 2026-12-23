"""AUDIT-08: a finding status change is audited as the principal who made it.

`transition_finding_status` used to write ``user_role="system" if not
actor_email else "user"``, so an admin's change read as role ``user`` and a bot
that passed an email read as a person. The row now comes from the
``AuditActor`` the caller passes (``human_actor`` / ``system_actor`` /
``api_token_actor``), the same factories every other audit writer uses.
"""
import os
import sys
import unittest
from datetime import date
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class Audit08StatusChangeRoleTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        os.environ["VALKEY_URL"] = ""
        os.environ["REDIS_URL"] = ""

        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.ctx = cls.app.app_context()
        cls.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(cls.app)

        from models import db as _db, User
        from models.native import (
            NativeProduct, NativeProject, NativeProjectMember, NativeEnvironment,
            NativeScanTool, NativeTest, NativeAppUser,
        )
        cls.db = _db
        cls.users = {}
        for uid, role in (("a08-admin", "admin"), ("a08-secadmin", "sec_admin"),
                          ("a08-po", "po"), ("a08-dev", "user")):
            u = User(id=uid, name=f"{role} person", email=f"{uid}@example.com")
            u.role = role
            _db.session.add(u)
            _db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username=uid))
            cls.users[role] = u
        _db.session.flush()

        pt = NativeProduct(name="Portfolio AUDIT-08")
        _db.session.add(pt)
        _db.session.flush()
        cls.project = NativeProject(name="audit-08-project", prod_type_id=pt.id)
        _db.session.add(cls.project)
        _db.session.flush()
        _db.session.add(NativeProjectMember(product_id=cls.project.id, user_id="a08-dev",
                                            access_level="developer"))
        env = NativeEnvironment(name="production", product_id=cls.project.id)
        _db.session.add(env)
        _db.session.flush()
        tool = _db.session.query(NativeScanTool).filter_by(name="Semgrep").first()
        if not tool:
            tool = NativeScanTool(name="Semgrep")
            _db.session.add(tool)
            _db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        _db.session.add(cls.test)
        _db.session.commit()
        cls.test_id = cls.test.id

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.db.session.rollback()

    def _finding(self, title):
        from models.native import NativeFinding
        f = NativeFinding(test_id=self.test_id, title=title, severity="High", description="d",
                          active=True, verified=False, false_p=False, risk_accepted=False,
                          duplicate=False, out_of_scope=False, risk_level="high", date=date.today())
        self.db.session.add(f)
        self.db.session.commit()
        return f.id

    def _audit(self, finding_id):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        rows = (self.db.session.query(AuditLog)
                .filter_by(target_type="finding", target_id=str(finding_id), action="status_change")
                .all())
        self.assertEqual(len(rows), 1, [(r.user_role, r.detail) for r in rows])
        return rows[0]

    def _transition(self, finding_id, **kwargs):
        from services.finding_state_service import transition_finding_status
        ok, err = transition_finding_status(self.db.session, finding_id, "active", False,
                                            reason="audit-08", **kwargs)
        self.assertTrue(ok, err)

    # --- the four principals -------------------------------------------------

    def test_admin_is_logged_as_admin(self):
        from utils.audit import human_actor
        admin = self.users["admin"]
        fid = self._finding("admin change")
        self._transition(fid, actor=human_actor(admin),
                         actor_email=admin.email, actor_name=admin.name)
        row = self._audit(fid)
        self.assertEqual(row.user_role, "admin")
        self.assertEqual(row.actor_type, "human")
        self.assertEqual(row.user_id, "a08-admin")

    def test_each_human_role_is_logged_as_that_role(self):
        from utils.audit import human_actor
        for role in ("sec_admin", "po", "user"):
            with self.subTest(role=role):
                person = self.users[role]
                fid = self._finding(f"{role} change")
                self._transition(fid, actor=human_actor(person),
                                 actor_email=person.email, actor_name=person.name)
                row = self._audit(fid)
                self.assertEqual(row.user_role, role)
                self.assertEqual(row.actor_type, "human")
                self.assertEqual(row.user_id, person.id)

    def test_a_job_is_logged_as_system_under_its_own_name(self):
        from utils.audit import system_actor
        fid = self._finding("job change")
        self._transition(fid, actor=system_actor("Scan stream auto-close"))
        row = self._audit(fid)
        self.assertEqual(row.user_role, "system")
        self.assertEqual(row.actor_type, "system")
        self.assertEqual(row.user_name, "Scan stream auto-close")
        self.assertIsNone(row.user_id)

    def test_a_bot_that_passes_an_email_is_still_system(self):
        """The AI auto-FP path passes an email for note authorship; it is not a person."""
        from utils.audit import system_actor
        fid = self._finding("bot change")
        self._transition(fid, actor=system_actor("AI review auto false positive"),
                         actor_email="ai-review@secops.local", actor_name="AI-Review-Bot")
        row = self._audit(fid)
        self.assertEqual(row.user_role, "system")
        self.assertEqual(row.actor_type, "system")

    def test_an_api_token_is_logged_as_api_token(self):
        from utils.audit import api_token_actor
        token = SimpleNamespace(id=4242, name="ci-gate", token_prefix="sc_abc123")
        fid = self._finding("token change")
        self._transition(fid, actor=api_token_actor(token))
        row = self._audit(fid)
        self.assertEqual(row.user_role, "api_token")
        self.assertEqual(row.actor_type, "api_token")
        self.assertEqual(row.api_token_id, 4242)
        self.assertEqual(row.api_token_prefix, "sc_abc123")
        self.assertIsNone(row.user_id)

    # --- a caller that names nobody -------------------------------------------

    def test_a_missing_actor_fails_loudly_under_the_test_runner(self):
        from services.finding_state_service import MissingAuditActor, transition_finding_status
        fid = self._finding("no actor in tests")
        with self.assertRaises(MissingAuditActor):
            transition_finding_status(self.db.session, fid, "active", False, reason="x")
        self.db.session.rollback()

    def test_a_missing_actor_outside_tests_falls_back_to_system_unknown_with_a_warning(self):
        fid = self._finding("no actor in production")
        env = {k: v for k, v in os.environ.items() if k != "PYTEST_CURRENT_TEST"}
        with patch.dict(os.environ, env, clear=True), \
                self.assertLogs("services.finding_state_service", level="WARNING") as logs:
            self._transition(fid)
        row = self._audit(fid)
        self.assertEqual(row.user_role, "system")
        self.assertEqual(row.actor_type, "system")
        self.assertEqual(row.user_name, "unknown")
        self.assertTrue(any("without an audit actor" in m for m in logs.output), logs.output)

    # --- RA / FP bundle decisions and the expiry job -------------------------

    def _decision_audit(self, action, target_type, target_id):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        rows = (self.db.session.query(AuditLog)
                .filter_by(action=action, target_type=target_type, target_id=str(target_id))
                .all())
        self.assertEqual(len(rows), 1, [(r.user_role, r.detail) for r in rows])
        return rows[0]

    def _approved_ra(self, name, expiration):
        from models.native import NativeFinding, NativeRiskAcceptance, NativeRiskAcceptanceFinding
        fid = self._finding(f"{name} finding")
        f = self.db.session.get(NativeFinding, fid)
        f.active, f.risk_accepted = False, True
        ra = NativeRiskAcceptance(name=name, status="approved", expiration_date=expiration,
                                  reactivate_expired=True)
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=fid))
        self.db.session.commit()
        return ra.id

    def test_an_admin_expiring_a_risk_acceptance_is_logged_as_admin(self):
        from datetime import timedelta
        from services.finding_state_service import manual_expire_risk_acceptance
        from utils.audit import human_actor
        admin = self.users["admin"]
        ra_id = self._approved_ra("A08 manual expiry", date.today() + timedelta(days=10))
        ok, msg, _ = manual_expire_risk_acceptance(self.db.session, ra_id, actor=human_actor(admin),
                                                   actor_email=admin.email, actor_name=admin.name)
        self.assertTrue(ok, msg)
        row = self._decision_audit("manual_expire", "risk_acceptance", ra_id)
        self.assertEqual(row.user_role, "admin")
        self.assertEqual(row.actor_type, "human")
        self.assertEqual(row.user_id, "a08-admin")

    def test_an_admin_withdrawing_a_false_positive_is_logged_as_admin(self):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding, NativeFinding
        from services.finding_state_service import delete_false_positive_bundle
        from utils.audit import human_actor
        admin = self.users["admin"]
        fid = self._finding("A08 fp withdrawal")
        f = self.db.session.get(NativeFinding, fid)
        f.active, f.false_p = False, True
        fp = NativeFalsePositive(name="A08 FP", justification="because")
        self.db.session.add(fp)
        self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=fid))
        self.db.session.commit()
        fp_id = fp.id
        ok, msg = delete_false_positive_bundle(self.db.session, fp_id, actor=human_actor(admin),
                                               actor_email=admin.email, actor_name=admin.name)
        self.assertTrue(ok, msg)
        row = self._decision_audit("retire_bundle", "false_positive", fp_id)
        self.assertEqual(row.user_role, "admin")
        self.assertEqual(row.actor_type, "human")
        self.assertEqual(row.user_id, "a08-admin")

    def test_the_expiry_job_is_logged_as_system(self):
        from datetime import timedelta
        from services.finding_state_service import expire_risk_acceptances
        from utils.audit import system_actor
        ra_id = self._approved_ra("A08 job expiry", date.today() - timedelta(days=1))
        stats = expire_risk_acceptances(self.db.session, actor=system_actor("Risk acceptance expiry"))
        self.assertGreaterEqual(stats["expired_ras_found"], 1)
        row = self._decision_audit("ra_expired", "risk_acceptance", ra_id)
        self.assertEqual(row.user_role, "system")
        self.assertEqual(row.actor_type, "system")
        self.assertEqual(row.user_name, "Risk acceptance expiry")
        self.assertIn("1 finding(s) reopened", row.detail)

    def test_the_expiry_job_without_an_actor_fails_loudly_but_a_dry_run_needs_none(self):
        from services.finding_state_service import MissingAuditActor, expire_risk_acceptances
        with self.assertRaises(MissingAuditActor):
            expire_risk_acceptances(self.db.session)
        self.db.session.rollback()
        expire_risk_acceptances(self.db.session, dry_run=True)

    # --- the routes pass the logged-in user ----------------------------------

    def _login(self, client, user_id):
        with client.session_transaction() as sess:
            sess["_user_id"] = user_id
            sess["_fresh"] = True

    @patch("services.ai_review_service.should_trigger_ai_review", return_value=False)
    def test_status_route_logs_the_admin_as_admin(self, _ai):
        fid = self._finding("route admin")
        client = self.app.test_client()
        self._login(client, "a08-admin")
        res = client.post(f"/finding/{fid}/status", data={"type": "active", "value": "false"},
                          headers={"X-Requested-With": "XMLHttpRequest"})
        self.assertLess(res.status_code, 400, res.get_data(as_text=True)[:300])
        row = self._audit(fid)
        self.assertEqual(row.user_role, "admin", (row.user_id, row.user_name, row.actor_type))
        self.assertEqual(row.actor_type, "human")

    @patch("services.ai_review_service.should_trigger_ai_review", return_value=False)
    def test_bulk_mitigate_logs_the_developer_under_their_role(self, _ai):
        fid = self._finding("route bulk dev")
        client = self.app.test_client()
        self._login(client, "a08-dev")
        res = client.post("/projects/bulk",
                          data={"finding_ids": f"[{fid}]", "action": "mitigated"})
        self.assertLess(res.status_code, 400, res.get_data(as_text=True)[:300])
        row = self._audit(fid)
        self.assertEqual(row.user_role, "user")
        self.assertEqual(row.actor_type, "human")
        self.assertEqual(row.user_id, "a08-dev")


if __name__ == "__main__":
    unittest.main()
