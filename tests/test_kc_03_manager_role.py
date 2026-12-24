"""KC-03 part 1: the read-only `manager` role (internal plan KC-03, §2).

- The central guard (services/read_only_guard.py): every POST/PUT/PATCH/DELETE rule in `app.url_map`, walked as a
  manager, answers 403 before any route decision, except the fixed allow-list of the person's own rows.
- Read scope: a manager reads every project (`reader_product_scope`, `granted_project_scope`, metrics, scan reports)
  and has no queue (`[]`, never None).
- Grants count for nothing: an owner grant still resolves to 'viewer', and no write capability is open.
- The settings pages open read-only (user decision S1 c); every other configuration page stays closed.

The role derivation (sign-in and sync, precedence, the group setting) is in tests/test_login_shapes.py.
"""
import os
import sys
import unittest
from datetime import date
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

#: The guard's allow-list, copied on purpose: a new endpoint joins it in both places, in the same change.
EXPECTED_ALLOW_LIST = {
    "auth.start", "auth.logout",
    "preferences.set_locale", "preferences.save_hints", "preferences.reset_hints", "preferences.save_email_notifications",
    "preferences.save_project_email_notifications",
    "whats_new.dismiss", "hints.next_hint", "hints.dismiss", "hints.turn_off",
}


def _hierarchy(db, name):
    from models.native import NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool, NativeTest
    portfolio = NativeProduct(name=f"Portfolio {name}")
    db.session.add(portfolio)
    db.session.flush()
    project = NativeProject(name=name, prod_type_id=portfolio.id)
    db.session.add(project)
    db.session.flush()
    env = NativeEnvironment(name="dev", product_id=project.id)
    db.session.add(env)
    db.session.flush()
    tool = db.session.query(NativeScanTool).filter_by(name="Trivy Scan").first()
    if tool is None:
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool)
        db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test)
    db.session.flush()
    finding = NativeFinding(test_id=test.id, title=f"CVE in {name}", severity="High", date=date.today(), active=True)
    db.session.add(finding)
    db.session.flush()
    return portfolio, project, finding


class _ManagerApp(unittest.TestCase):
    """One app and schema per class; a manager holding an owner grant (direct, portfolio and team) on project A."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        run_migrations(cls.app)
        from models import NativeAppUser, User, db
        from models.native import (NativeProductMember, NativeProjectMember, NativeProjectTeam, NativeTeam,
                                   NativeTeamMember)
        cls.db = db
        users = {}
        for uid, role in (("mgr", "manager"), ("plain", "user"), ("sec", "sec_admin")):
            u = User(id=uid, name=f"{uid} person", email=f"{uid}@example.com")
            u.role = role
            db.session.add(u)
            db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username=uid))
            users[uid] = u
        db.session.flush()
        cls.portfolio_a, cls.project_a, cls.finding_a = _hierarchy(db, "project-a")
        cls.portfolio_b, cls.project_b, cls.finding_b = _hierarchy(db, "project-b")
        db.session.add(NativeProjectMember(product_id=cls.project_a.id, user_id="mgr", access_level="owner"))
        db.session.add(NativeProductMember(product_type_id=cls.portfolio_a.id, user_id="mgr", access_level="owner"))
        team = NativeTeam(name="Leads")
        db.session.add(team)
        db.session.flush()
        db.session.add(NativeTeamMember(team_id=team.id, user_id="mgr"))
        db.session.add(NativeProjectTeam(product_id=cls.project_b.id, team_id=team.id, access_level="maintainer"))
        db.session.commit()
        cls.ids = {"project_a": cls.project_a.id, "project_b": cls.project_b.id, "finding_a": cls.finding_a.id}

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.client = self.app.test_client()

    def user(self, uid):
        from models import User
        return self.db.session.get(User, uid)

    def login(self, uid):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = uid
            sess["_fresh"] = True


class GuardTestCase(_ManagerApp):

    def _path(self, rule):
        """A URL for `rule` with every argument filled (1 for an int, 'x' otherwise), checked to route back to it."""
        from werkzeug.routing import IntegerConverter
        values = dict(rule.defaults or {})
        for arg in rule.arguments:
            if arg not in values:
                values[arg] = 1 if isinstance(rule._converters.get(arg), IntegerConverter) else "x"
        built = rule.build(values, append_unknown=False)
        return None if built is None else built[1]

    def _write_rules(self):
        adapter = self.app.url_map.bind("localhost")
        found, unroutable = [], []
        for rule in self.app.url_map.iter_rules():
            for method in sorted((rule.methods or set()) & WRITE_METHODS):
                path = self._path(rule)
                try:
                    endpoint, _args = adapter.match(path, method=method) if path else (None, None)
                except Exception:
                    endpoint = None
                if endpoint != rule.endpoint:
                    unroutable.append((rule.rule, method))
                    continue
                found.append((rule.endpoint, method, path))
        return found, unroutable

    def test_every_write_rule_answers_403_to_a_manager(self):
        from models.dashboard import AuditLog
        found, unroutable = self._write_rules()
        self.assertEqual(unroutable, [], "the walk could not build a URL that routes back to these rules")
        self.assertGreater(len(found), 200, "the walk found too few write rules to mean anything")
        audit_before = self.db.session.query(AuditLog).count()
        self.login("mgr")
        walked = 0
        for endpoint, method, path in found:
            if endpoint in EXPECTED_ALLOW_LIST:
                continue
            with self.subTest(endpoint=endpoint, method=method, path=path):
                res = self.client.open(path, method=method, data={"x": "1"})
                self.assertEqual(res.status_code, 403, f"{method} {path} answered {res.status_code}")
                walked += 1
        self.assertGreater(walked, 200)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(AuditLog).count(), audit_before, "a refused request wrote an audit row")

    def test_the_allow_list_is_fixed_and_every_entry_is_a_real_write_endpoint(self):
        from services.read_only_guard import ALLOWED_WRITE_ENDPOINTS
        self.assertEqual(set(ALLOWED_WRITE_ENDPOINTS), EXPECTED_ALLOW_LIST)
        found, _ = self._write_rules()
        self.assertEqual({endpoint for endpoint, _m, _p in found} & EXPECTED_ALLOW_LIST, EXPECTED_ALLOW_LIST)

    def test_the_allow_list_passes_the_guard(self):
        self.login("mgr")
        for path, data in (("/preferences/locale", {"locale": "en"}), ("/preferences/hints", {}),
                           ("/preferences/hints/reset", {}), ("/preferences/email-notifications", {"level": "global"}),
                           ("/preferences/email-notifications/project", {"level": "global"}),
                           ("/whats-new/dismiss", {}), ("/hints/next", {"page": "nowhere"}), ("/hints/x/dismiss", {}),
                           ("/hints/off", {}), ("/auth/logout", {})):
            with self.subTest(path=path):
                res = self.client.post(path, data=data)
                self.assertNotEqual(res.status_code, 403, path)

    def test_the_guard_answers_before_csrf(self):
        """With CSRF on, a manager's form without a token is the same 403, not CSRFProtect's 400."""
        self.app.config["WTF_CSRF_ENABLED"] = True
        try:
            self.login("mgr")
            res = self.client.post(f"/finding/{self.ids['finding_a']}/note", data={"note": "hello"})
            self.assertEqual(res.status_code, 403)
        finally:
            self.app.config["WTF_CSRF_ENABLED"] = False

    def test_the_answer_is_a_page_or_json_with_a_fixed_text(self):
        self.login("mgr")
        page = self.client.post(f"/finding/{self.ids['finding_a']}/note", data={"note": "hello"})
        self.assertEqual(page.status_code, 403)
        self.assertIn("Your role can see every project but cannot change anything.", page.get_data(as_text=True))
        api = self.client.post("/api/v2/import-scan/", data={})
        self.assertEqual(api.status_code, 403)
        self.assertEqual(api.get_json(), {"error": "read_only_role"})
        xhr = self.client.post("/hints/off", headers={"Accept": "application/json"})
        self.assertNotEqual(xhr.status_code, 403, "allow-listed, whatever the client accepts")

    def test_other_roles_and_reads_are_not_touched(self):
        from services import read_only_guard
        with self.app.test_request_context("/x", method="POST"):
            self.assertIsNone(read_only_guard.refusal(self.user("plain")))
            self.assertIsNone(read_only_guard.refusal(self.user("sec")))
            self.assertIsNotNone(read_only_guard.refusal(self.user("mgr")))
        for method in ("GET", "HEAD", "OPTIONS"):
            with self.app.test_request_context("/x", method=method):
                self.assertIsNone(read_only_guard.refusal(self.user("mgr")))
        with self.app.test_request_context("/x", method="POST"):
            self.assertIsNone(read_only_guard.refusal(SimpleNamespace(is_authenticated=False, role="manager")))

    def test_a_plain_users_note_still_goes_through(self):
        """The guard narrows the manager only: a user without grants still adds a note (BUG-05's viewer rule)."""
        self.login("plain")
        res = self.client.post(f"/finding/{self.ids['finding_a']}/note", data={"note": "plain note"})
        self.assertEqual(res.status_code, 302)


class ReadScopeTestCase(_ManagerApp):

    def test_the_manager_reads_every_project(self):
        from routes.dashboard import reader_product_scope
        from services.access_service import granted_project_scope
        from services.metrics_scope_service import resolve_allowed_project_ids
        from services.portfolio_reach_service import viewer_scope
        mgr = self.user("mgr")
        self.assertIsNone(reader_product_scope(mgr))
        self.assertIsNone(granted_project_scope(mgr))
        self.assertIsNone(resolve_allowed_project_ids(mgr))
        self.assertIsNone(viewer_scope(mgr))
        # A plain user without grants is unchanged: `[]`, "sees nothing".
        plain = self.user("plain")
        self.assertEqual(reader_product_scope(plain), [])
        self.assertEqual(granted_project_scope(plain), [])

    def test_the_manager_has_no_queue(self):
        from routes.dashboard import _workbench_scope_product_ids
        mgr = self.user("mgr")
        with self.app.test_request_context("/"):
            self.assertEqual(_workbench_scope_product_ids("triage", mgr), [])
            self.assertEqual(_workbench_scope_product_ids("my_queue", mgr), [])
            self.assertIsNone(_workbench_scope_product_ids("findings", mgr))

    def test_grants_count_for_nothing(self):
        from services.access_service import (get_all_project_access_levels, get_product_access_level,
                                             get_project_access_level, get_user_project_access_map,
                                             has_explicit_project_access, project_scope_at_level)
        mgr = self.user("mgr")
        self.assertEqual(get_project_access_level(mgr, self.ids["project_a"]), "viewer")
        self.assertEqual(get_project_access_level(mgr, self.ids["project_b"]), "viewer")
        self.assertEqual(get_product_access_level(mgr, self.portfolio_a.id), "viewer")
        self.assertEqual(set(get_all_project_access_levels(mgr).values()), {"viewer"})
        self.assertEqual(get_user_project_access_map(mgr), {})
        self.assertFalse(has_explicit_project_access(mgr, self.ids["project_a"], "viewer"))
        self.assertEqual(project_scope_at_level(mgr, "owner"), [])

    def test_scan_reports_open_and_list_but_are_not_requested(self):
        from services.scan_report_access import list_scope, may_open_report, may_request_portfolio
        mgr = self.user("mgr")
        report = SimpleNamespace(project_id=self.ids["project_b"], kind="environment", product_type_id=None,
                                 scope_json=None)
        self.assertTrue(may_open_report(mgr, report))
        self.assertIsNone(list_scope(mgr))
        self.assertFalse(may_request_portfolio(mgr, self.portfolio_a.id))
        self.assertFalse(may_open_report(self.user("plain"), report))

    def test_no_write_capability_is_open(self):
        from services.action_capability_service import ActionCapabilityService as Caps
        from services.risk_approval_service import is_eligible_approver, resolve_eligible_approver_emails
        from models.native import NativeFinding, NativeRiskAcceptance
        mgr = self.user("mgr")
        session = self.db.session
        reads = {"export_suppressions"}
        for pid in (self.ids["project_a"], self.ids["project_b"]):
            for name, decision in Caps.get_project_capabilities(session, mgr, pid).items():
                with self.subTest(project=pid, action=name):
                    self.assertEqual(bool(decision), name in reads, decision)
        finding = session.get(NativeFinding, self.ids["finding_a"])
        for name, decision in Caps.get_finding_capabilities(session, mgr, finding,
                                                            project_id=self.ids["project_a"]).items():
            with self.subTest(action=name):
                self.assertFalse(decision, decision)
        self.assertEqual(Caps.get_bulk_capabilities(session, mgr, [self.ids["project_a"]]),
                         {"false_positive": False, "risk_acceptance": False, "create_issue": False})
        self.assertFalse(Caps.can_finding_add_note(session, mgr, finding, project_id=self.ids["project_a"]))
        self.assertFalse(Caps.can_product_manage_dast_routes(session, mgr, self.portfolio_a.id))
        ra = NativeRiskAcceptance(name="RA for the manager test", status="pending")
        ra.findings.append(finding)
        session.add(ra)
        session.flush()
        try:
            eligible, reason = is_eligible_approver(mgr, ra, session=session)
            self.assertFalse(eligible)
            self.assertTrue(reason)
            self.assertNotIn("mgr@example.com", resolve_eligible_approver_emails(ra, session=session))
            self.assertIn("sec@example.com", resolve_eligible_approver_emails(ra, session=session))
        finally:
            session.rollback()


class PagesTestCase(_ManagerApp):

    def _get(self, path):
        self.login("mgr")
        return self.client.get(path)

    def test_the_read_pages_open(self):
        for path in ("/", "/findings", "/brief", "/metrics/operations", "/triage", "/my-queue",
                     f"/project/{self.ids['project_a']}", f"/finding/{self.ids['finding_a']}"):
            with self.subTest(path=path):
                self.assertEqual(self._get(path).status_code, 200, path)

    def test_the_brief_offers_the_triage_queue_to_staff_not_to_the_manager(self):
        """The manager has no queue (the page is empty for it), so the brief shows it no button (ALIAS-CLEANUP-01)."""
        self.assertNotIn('data-brief-triage-link', self._get("/brief").get_data(as_text=True))
        self.login("sec")
        html = self.client.get("/brief").get_data(as_text=True)
        self.assertIn('data-brief-triage-link', html)

    def test_the_settings_pages_open_read_only(self):
        """User decision S1 c: the settings pages open, every field read-only; branding stays admin only."""
        for category in ("application", "authentication", "ai-review", "mail", "scans", "advisory"):
            with self.subTest(category=category):
                res = self._get(f"/config/settings/{category}")
                self.assertEqual(res.status_code, 200, category)
        html = self._get("/config/settings/authentication").get_data(as_text=True)
        field = html[html.index('id="reg-KEYCLOAK_MANAGER_GROUP"'):]
        self.assertIn("disabled", field[:field.index(">")])
        self.assertEqual(self._get("/config/connected-features").status_code, 200)
        self.assertEqual(self._get("/config/settings/branding").status_code, 403)

    def test_the_other_configuration_pages_stay_closed(self):
        for path in ("/config/users", "/config/audit", "/config/job-health", "/config/api-tokens", "/config"):
            with self.subTest(path=path):
                res = self._get(path)
                self.assertEqual(res.status_code, 302, path)

    def test_a_setting_save_is_refused_by_the_guard(self):
        res = self._get("/")
        self.assertEqual(res.status_code, 200)
        save = self.client.post("/config/settings/registry/save",
                                data={"group": "authentication|Sign-in", "KEYCLOAK_MANAGER_GROUP": "leads"})
        self.assertEqual(save.status_code, 403)
        from services.settings_service import SettingsService
        self.assertIsNone(SettingsService().get("KEYCLOAK_MANAGER_GROUP"))


if __name__ == "__main__":
    unittest.main()
