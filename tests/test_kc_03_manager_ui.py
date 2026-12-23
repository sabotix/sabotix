"""KC-03 part 3: what a manager sees (internal plan KC-03, §5).

- The sidebar: no queues, no user, audit or branding entries, the Scans group with the scan history only; the brief, Operations and the settings pages it may read, in the Settings, Integrations and Administration groups, each with a "Read only" chip (NAV-01 K6: no group of its own).
- The role badge and button on the Users page, the role option of Add user, "Müdür" in Turkish.
- No write control on any page a manager visits: every POST form on those pages goes to an endpoint the central guard
  lets through (the person's own preferences), and the pages of the project and the finding carry none of the forms
  other roles get. The guard is the guarantee (tests/test_kc_03_manager_role.py); this keeps the courtesy honest.
- The three lists that must leave a manager out although they hold a grant: the Manage Access user picker, the issue
  binding's owner line and the review-case assignee list.
"""
import os
import sys
import unittest
from html.parser import HTMLParser

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.test_kc_03_manager_role import _ManagerApp


class _Forms(HTMLParser):
    """Every <form method=post> of a page: its action and whether it has a submit control."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self._open = None
        self.stray_submits = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'form':
            self._open = {'method': (a.get('method') or 'get').lower(), 'action': a.get('action') or '',
                          'submit': False}
            self.forms.append(self._open)
        elif tag == 'button' and (a.get('type') or 'submit').lower() == 'submit' or (
                tag == 'input' and (a.get('type') or '').lower() == 'submit'):
            if self._open is not None:
                self._open['submit'] = True
            else:
                self.stray_submits += 1
        if a.get('formaction'):
            self.forms.append({'method': 'post', 'action': a['formaction'], 'submit': True})

    def handle_endtag(self, tag):
        if tag == 'form':
            self._open = None


class _UiApp(_ManagerApp):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from models import NativeAppUser, User
        for uid, role, locale in (("adm", "admin", None), ("mgr_tr", "manager", "tr"), ("mgr2", "manager", None)):
            u = User(id=uid, name=f"{uid} person", email=f"{uid}@example.com")
            u.role = role
            if locale:
                u.locale = locale
            cls.db.session.add(u)
            cls.db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username=uid))
        cls.db.session.commit()

    def login(self, uid):
        from flask_babel import refresh
        super().login(uid)
        refresh()

    def get(self, uid, path):
        self.login(uid)
        res = self.client.get(path)
        self.assertEqual(res.status_code, 200, path)
        return res.get_data(as_text=True)

    def url(self, endpoint, **values):
        from flask import url_for
        with self.app.test_request_context():
            return url_for(endpoint, **values)


class MenuTestCase(_UiApp):

    def test_the_manager_sidebar_has_no_queue_scan_or_admin_entries(self):
        page = self.get("mgr", "/")
        html = page.split("</aside>")[0]   # the sidebar
        for gone in ("/my-queue", "/triage", "/review-queue", "/config/users", "/config/audit", "/config/products",
                     "/scans/run", "/manual-scans/run", "/scans/schedules", "/scans/api", "/developers"):
            with self.subTest(gone=gone):
                self.assertNotIn(f'href="{gone}', html)
        # the activity drawer's footer links to no queue either
        for gone in ("/my-queue", "/triage"):
            with self.subTest(drawer=gone):
                self.assertNotIn(f'href="{gone}', page)
        # "/renovate" is left out: since NAV-DEPUPD-01 the item follows the Dependency updates switch, which is off
        # here (tests/test_nav_depupd_01.py covers it for every role).
        for kept in ("/products", "/findings", "/brief", "/metrics/operations", "/reports/issues", "/reports/scan/"):
            with self.subTest(kept=kept):
                self.assertIn(f'href="{kept}', html)

    def test_the_manager_sidebar_links_the_settings_pages_read_only_without_branding(self):
        html = self.get("mgr", "/")
        for category in ("authentication", "mail", "application", "scans", "ai-review",
                         "advisory", "siem"):
            with self.subTest(category=category):
                self.assertIn(f'href="/config/settings/{category}', html)
        self.assertIn('href="/config/connected-features', html)
        self.assertNotIn('/config/settings/branding', html)
        # NAV-01 K6: the pages sit in the three ordinary groups; there is no group of its own, and each page is marked
        sidebar = html.split("</aside>")[0]
        self.assertNotIn("readonlySettingsSubmenu", sidebar)
        for group in ("settingsSubmenu", "integrationsSubmenu", "adminSubmenu"):
            self.assertIn(f'id="{group}"', sidebar)
        self.assertEqual(sidebar.count("nav-item-chip"), 8)
        self.assertIn("Read only", sidebar)
        # and every one of those links opens for a manager
        for category in ("authentication", "mail", "application", "scans", "ai-review",
                         "advisory", "siem"):
            self.assertEqual(self.client.get(f"/config/settings/{category}").status_code, 200, category)

    def test_a_security_admin_keeps_the_whole_menu(self):
        html = self.get("sec", "/")
        for kept in ("/my-queue", "/triage", "/brief", "/config/users", "/metrics/operations"):
            with self.subTest(kept=kept):
                self.assertIn(f'href="{kept}', html)
        self.assertNotIn("readonlySettingsSubmenu", html)
        self.assertNotIn("nav-item-chip", html)

    def test_a_plain_user_has_no_manager_entries(self):
        html = self.get("plain", "/")
        self.assertNotIn("readonlySettingsSubmenu", html)
        self.assertNotIn("settingsSubmenu", html)
        self.assertNotIn("nav-item-chip", html)
        self.assertNotIn('href="/brief', html)
        self.assertIn('href="/my-queue', html)


class RoleLabelTestCase(_UiApp):

    def test_the_badge_reads_manager_in_english(self):
        self.assertIn("MANAGER", self.get("mgr", "/"))

    def test_the_badge_reads_mudur_in_turkish(self):
        html = self.get("mgr_tr", "/")
        self.assertIn("MÜDÜR", html)
        # NAV-01 K6: no group of its own; the settings pages carry a "Salt okunur" chip
        sidebar = html.split("</aside>")[0]
        self.assertNotIn("Ayarlar (salt okunur)", sidebar)
        self.assertIn("Salt okunur", sidebar)

    def test_the_label_follows_the_enum_in_both_languages(self):
        from flask_babel import force_locale
        from services.locale_service import ENUM_LABELS
        with self.app.test_request_context():
            with force_locale("en"):
                self.assertEqual(str(ENUM_LABELS["role"]["manager"]), "Manager")
            with force_locale("tr"):
                self.assertEqual(str(ENUM_LABELS["role"]["manager"]), "Müdür")


class UsersPageTestCase(_UiApp):

    def test_the_users_page_shows_the_chip_and_the_button(self):
        html = self.get("adm", "/config/users")
        # UX-2 A1: the role is a select with an Apply button, no longer one button per role.
        self.assertIn('<option value="manager" selected>Manager</option>', html)
        self.assertIn('<option value="manager">Manager</option>', html)
        self.assertIn(" Manager</span>", html)   # the chip of the managers in the table

    def test_the_role_button_posts_to_the_existing_role_route(self):
        html = self.get("adm", "/config/users")
        row = html[html.index('<option value="manager" selected>'):]
        self.assertIn(self.url("config.update_role", uid="mgr2"), html)
        self.assertIn('data-role-apply', row)

    def test_the_users_page_is_closed_to_a_manager(self):
        self.login("mgr")
        self.assertEqual(self.client.get("/config/users").status_code, 302)


class NoWriteControlsTestCase(_UiApp):

    #: The endpoints a form may post to for a manager: the guard's allow-list.
    def _allowed(self):
        from services.read_only_guard import ALLOWED_WRITE_ENDPOINTS
        return set(ALLOWED_WRITE_ENDPOINTS)

    def _post_endpoints(self, html):
        parser = _Forms()
        parser.feed(html)
        adapter = self.app.url_map.bind("localhost")
        found = []
        for form in parser.forms:
            if form["method"] != "post" or not form["submit"]:
                continue
            action = form["action"].split("?", 1)[0].split("#", 1)[0]
            try:
                endpoint, _args = adapter.match(action, method="POST")
            except Exception:
                endpoint = f"?{action}"
            found.append(endpoint)
        return found

    def _pages(self):
        a, b = self.ids["project_a"], self.ids["finding_a"]
        return [
            "/", "/products", "/findings", "/brief", "/metrics/posture", "/metrics/flow", "/metrics/operations",
            "/renovate", "/reports/issues", "/reports/scan/", "/reports/scan/schedules",
            "/risk-acceptances/", "/false-positives/", "/performance", "/data-sources",
            f"/project/{a}", f"/project/{a}?partial=1", f"/finding/{b}",
            "/config/settings/application", "/config/settings/authentication", "/config/settings/mail",
            "/config/settings/scans", "/config/settings/ai-review", "/config/settings/advisory",
            "/config/settings/siem", "/config/connected-features",
            "/profile/", "/scans",
        ]

    def test_no_page_of_a_manager_posts_anywhere_but_to_their_own_preferences(self):
        allowed = self._allowed()
        leaks = {}
        for path in self._pages():
            html = self.get("mgr", path)
            bad = sorted({e for e in self._post_endpoints(html) if e not in allowed})
            if bad:
                leaks[path] = bad
        self.assertEqual(leaks, {}, "write forms shown to a manager")

    def test_the_check_sees_the_forms_other_roles_get(self):
        """A control: the same pages do carry write forms for a security admin, so the test above can fail."""
        allowed = self._allowed()
        found = set()
        for path in (f"/project/{self.ids['project_a']}", f"/finding/{self.ids['finding_a']}", "/findings"):
            found |= {e for e in self._post_endpoints(self.get("sec", path)) if e not in allowed}
        self.assertTrue(found, "no write form found for a security admin: the walk above proves nothing")

    def test_the_sign_in_section_has_no_save_button_for_a_manager_but_keeps_it_for_an_admin(self):
        mgr = self.get("mgr", "/config/settings/authentication")
        adm = self.get("adm", "/config/settings/authentication")
        section = lambda html: html[html.index('id="reg-KEYCLOAK_MANAGER_GROUP"'):]
        self.assertNotIn("Save changes", section(mgr))
        self.assertIn("Save changes", section(adm))

    def test_the_finding_and_project_pages_offer_no_edit_buttons(self):
        import re
        project = self.get("mgr", f"/project/{self.ids['project_a']}")
        finding = self.get("mgr", f"/finding/{self.ids['finding_a']}")
        findings = self.get("mgr", "/findings")
        for label, html in (("project", project), ("finding", finding), ("findings", findings)):
            with self.subTest(page=label):
                # a control is a button or link whose text is the action; prose that names an action is not one
                for text in ("Manage Access", "Create issue", "Mark false positive", "Request risk acceptance",
                             "Run scan", "Project Settings"):
                    self.assertIsNone(re.search(rf"{re.escape(text)}\s*</(button|a)>", html), text)


class ListsTestCase(_UiApp):
    """The grants a manager holds (direct, portfolio, team) are kept but count for nothing; three lists leave them out."""

    def test_the_manage_access_picker_leaves_a_manager_out(self):
        for url in (f"/config/products/{self.ids['project_a']}/access",
                    f"/config/products/{self.ids['project_a']}/access?partial=1"):
            html = self.get("adm", url)
            with self.subTest(url=url):
                self.assertIn('data-user-id="plain"', html)    # a user is offered
                self.assertIn('data-user-id="sec"', html)
                self.assertNotIn('data-user-id="mgr"', html)
                self.assertNotIn('data-user-id="mgr2"', html)

    def test_the_manage_access_table_still_names_the_manager_who_holds_a_grant(self):
        html = self.get("adm", f"/config/products/{self.ids['project_a']}/access")
        self.assertIn("mgr person", html)

    def test_the_portfolio_access_picker_leaves_a_manager_out(self):
        html = self.get("adm", f"/config/product-types/{self.portfolio_a.id}/access")
        self.assertIn('data-user-id="plain"', html)
        self.assertNotIn('data-user-id="mgr"', html)

    def test_the_binding_owner_line_leaves_a_manager_out(self):
        from services import issue_binding_service as bindings
        names = bindings.project_owner_names(self.ids["project_a"])
        self.assertNotIn("mgr person", names)
        from models.native import NativeProjectMember
        self.db.session.add(NativeProjectMember(product_id=self.ids["project_a"], user_id="plain",
                                                access_level="owner"))
        self.db.session.commit()
        self.addCleanup(self._drop_member, "plain")
        self.assertEqual(bindings.project_owner_names(self.ids["project_a"]), ["plain person"])

    def _drop_member(self, uid):
        from models.native import NativeProjectMember
        self.db.session.query(NativeProjectMember).filter_by(user_id=uid, product_id=self.ids["project_a"]).delete()
        self.db.session.commit()

    def test_the_case_assignee_list_leaves_a_manager_out(self):
        from routes.dashboard import _assignable_users
        scoped = [u.email for u in _assignable_users(self.db.session, [self.ids["project_a"]])]
        self.assertNotIn("mgr@example.com", scoped)
        everyone = [u.email for u in _assignable_users(self.db.session, None)]
        self.assertNotIn("mgr@example.com", everyone)
        self.assertNotIn("mgr2@example.com", everyone)
        self.assertIn("plain@example.com", everyone)
        self.assertIn("sec@example.com", everyone)

    def test_a_user_granted_on_the_project_is_still_offered(self):
        from models.native import NativeProjectMember
        from routes.dashboard import _assignable_users
        self.db.session.add(NativeProjectMember(product_id=self.ids["project_a"], user_id="plain",
                                                access_level="developer"))
        self.db.session.commit()
        self.addCleanup(self._drop_member, "plain")
        scoped = [u.email for u in _assignable_users(self.db.session, [self.ids["project_a"]])]
        self.assertEqual(scoped, ["plain@example.com"])


if __name__ == "__main__":
    unittest.main()
