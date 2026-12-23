"""I18N-11: the first-sign-in language dialog.

A signed-in user whose `dashboard_user.locale` is NULL gets an empty placeholder on a normal full page (never text);
the fragment at /locale-prompt is the dialog, in the language it suggests (Accept-Language only preselects it); Save is
the sidebar selector's own route (same validation, same audit); closing it is remembered in the session only; the
what's-new window and the hints never share the page; API routes, errors, redirects, POSTs and fragments never get it;
`select_locale()` is unchanged.
"""
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

PLACEHOLDER = '<div hidden data-locale-prompt-src="/locale-prompt"></div>'
DIALOG = 'id="localePromptModal"'
WN_SRC = "data-whats-new-src"
HINT_SRC = 'data-hint-src="/hints/next"'
PAGE = "/standards/owasp"


class SuggestLocaleTestCase(unittest.TestCase):

    def _suggest(self, header):
        from werkzeug.datastructures import LanguageAccept
        from werkzeug.http import parse_accept_header
        from services.locale_service import suggest_locale
        return suggest_locale(parse_accept_header(header, LanguageAccept))

    def test_the_browsers_first_supported_language(self):
        self.assertEqual(self._suggest("tr-TR,tr;q=0.9"), "tr")
        self.assertEqual(self._suggest("en-US"), "en")
        self.assertEqual(self._suggest("de-DE,tr;q=0.5,en;q=0.4"), "tr")
        self.assertEqual(self._suggest("en;q=0.5,tr;q=0.9"), "tr")

    def test_no_supported_match_is_none(self):
        for header in ("de-DE", "*", "tr;q=0", "", "fr, de;q=0.8"):
            with self.subTest(header=header):
                self.assertIsNone(self._suggest(header))
        from services.locale_service import suggest_locale
        self.assertIsNone(suggest_locale(None))

    def test_the_module_says_accept_language_only_suggests(self):
        import services.locale_service as module
        self.assertIn("suggest_locale", module.__doc__)
        self.assertIn("never takes part in", module.__doc__.replace("\n", " "))


class PromptTestCase(unittest.TestCase):

    VERSION = "0.7.2"

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.app.config["CACHE"] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        self.db = db
        db.create_all()
        # What's new is dismissed for everyone unless a test says otherwise, so it does not take the page.
        for uid, locale in (("lp-new", None), ("lp-en", "en"), ("lp-tr", "tr"), ("lp-new2", None)):
            u = User(id=uid, name=uid, email=f"{uid}@test.com")
            u.role, u.locale = "user", locale
            u.whats_new_dismissed_version = "99.0.0"
            db.session.add(u)
        db.session.commit()
        self.version = mock.patch("routes.whats_new.get_app_version", side_effect=lambda: self.VERSION)
        self.version.start()
        self.client = self.app.test_client()

    def tearDown(self):
        self.version.stop()
        from services.branding_service import BrandingService
        BrandingService.invalidate_cache()
        self.db.session.remove()
        self.ctx.pop()

    # --- helpers -----------------------------------------------------------------------------------------------

    def _fresh(self):
        from flask import g
        from flask_babel import refresh
        g.pop("_login_user", None)
        refresh()

    def _login(self, uid, client=None):
        self._fresh()
        with (client or self.client).session_transaction() as sess:
            sess["_user_id"] = uid
            sess["_fresh"] = True

    def _get(self, path=PAGE, client=None, **kw):
        self._fresh()
        return (client or self.client).get(path, **kw)

    def _fragment(self, accept=None, client=None):
        headers = {"Accept-Language": accept} if accept is not None else {}
        return self._get("/locale-prompt", client=client, headers=headers)

    def _user(self, uid):
        from models import User
        self.db.session.expire_all()
        return self.db.session.get(User, uid)

    def _set_user(self, uid, **fields):
        user = self._user(uid)
        for name, value in fields.items():
            setattr(user, name, value)
        self.db.session.commit()

    def _set_default(self, value):
        from services.branding_service import BrandingService
        self.app.config["SETTINGS_SERVICE"].set("DEFAULT_LOCALE", value)
        BrandingService.invalidate_cache()

    def _checked(self, html):
        return re.findall(r'value="(\w+)" checked', html)

    # --- who gets it -------------------------------------------------------------------------------------------

    def test_a_page_gets_only_the_placeholder_when_locale_is_null(self):
        self._login("lp-new")
        html = self._get().data.decode()
        self.assertEqual(html.count(PLACEHOLDER), 1)
        self.assertLess(html.index(PLACEHOLDER), html.rindex("</body>"))
        # No dialog text and no form in the page's own HTML.
        self.assertNotIn(DIALOG, html)
        self.assertNotIn("Choose your language", html)

    def test_nobody_else_gets_it(self):
        for uid in ("lp-en", "lp-tr"):
            with self.subTest(user=uid):
                client = self.app.test_client()
                self._login(uid, client)
                self.assertNotIn(PLACEHOLDER, self._get(client=client).data.decode())
                self.assertEqual(self._fragment(client=client).status_code, 204)
        # Not signed in: the fragment needs a login and no page carries the placeholder.
        anonymous = self.app.test_client()
        self.assertIn(self._get("/locale-prompt", client=anonymous).status_code, (302, 401))
        self.assertNotIn("data-locale-prompt-src", self._get("/login", client=anonymous).data.decode())

    def test_the_fragment_is_the_dialog_and_writes_nothing(self):
        self._login("lp-new")
        resp = self._fragment(accept="en-US")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers["Cache-Control"], "no-store")
        html = resp.data.decode()
        self.assertIn(DIALOG, html)
        self.assertIn('action="/preferences/locale"', html)
        self.assertIn('name="locale"', html)
        self.assertIn('name="next"', html)
        self.assertIn("English", html)
        self.assertIn("Türkçe", html)
        self.assertNotIn("data-app-shell", html)
        self.assertNotIn("<script", html)
        self.assertIsNone(self._user("lp-new").locale)
        with self.client.session_transaction() as sess:
            self.assertNotIn("locale_prompt_closed_for", sess)
        # The fragment did not use up the session: the page still gets the placeholder.
        self.assertIn(PLACEHOLDER, self._get().data.decode())

    def test_the_fragment_is_csp_safe_and_uses_the_design_system(self):
        self._login("lp-new")
        html = self._fragment(accept="en-US").data.decode()
        self.assertNotRegex(html, r"\son\w+=")            # no inline event handlers
        self.assertNotRegex(html, r"#[0-9a-fA-F]{3,6}\b")   # no raw hex colour
        self.assertNotIn("style=", html)
        self.assertIn('class="modal fade"', html)           # the ui.modal macro
        self.assertIn("data-bs-dismiss=\"modal\"", html)    # Not now / close are Bootstrap's own

    # --- the suggestion ----------------------------------------------------------------------------------------

    def test_the_suggestion_follows_accept_language(self):
        self._login("lp-new")
        tr = self._fragment(accept="tr-TR,tr;q=0.9").data.decode()
        self.assertEqual(self._checked(tr), ["tr"])
        self.assertIn("Dilinizi seçin", tr)         # written in the language it suggests
        self.assertIn("Tarayıcınızın diline göre önceden seçildi.", tr)
        en = self._fragment(accept="en-US").data.decode()
        self.assertEqual(self._checked(en), ["en"])
        self.assertIn("Choose your language", en)
        self.assertIn("Preselected from your browser", en)

    def test_no_supported_match_preselects_the_current_default(self):
        self._login("lp-new")
        html = self._fragment(accept="de-DE").data.decode()
        self.assertEqual(self._checked(html), ["en"])
        self.assertNotIn("Preselected from your browser", html)
        self._set_default("tr")
        html = self._fragment(accept="de-DE").data.decode()
        self.assertEqual(self._checked(html), ["tr"])
        self.assertIn("Dilinizi seçin", html)
        self.assertNotIn("Tarayıcınızın diline göre", html)
        # No header at all behaves the same.
        self.assertEqual(self._checked(self._fragment().data.decode()), ["tr"])
        # A supported browser language still wins over the default.
        self.assertEqual(self._checked(self._fragment(accept="en-US").data.decode()), ["en"])

    def test_rendering_is_unchanged_by_accept_language(self):
        """The header only preselects the dialog: the page itself stays in the admin's default."""
        self._login("lp-new")
        html = self._get(headers={"Accept-Language": "tr-TR,tr;q=0.9"}).data.decode()
        self.assertIn('<html lang="en">', html)
        self._set_default("tr")
        html = self._get(headers={"Accept-Language": "en-US"}).data.decode()
        self.assertIn('<html lang="tr">', html)
        from services.locale_service import select_locale
        with self.app.test_request_context("/", headers={"Accept-Language": "en-US"}):
            self.assertEqual(select_locale(), "tr")

    # --- save --------------------------------------------------------------------------------------------------

    def test_save_stores_the_choice_audits_it_and_the_dialog_never_returns(self):
        from models.dashboard import AuditLog
        self._login("lp-new")
        self.assertIn(PLACEHOLDER, self._get().data.decode())
        resp = self.client.post("/preferences/locale", data={"locale": "tr", "next": PAGE})
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith(PAGE), resp.headers["Location"])
        self.assertEqual(self._user("lp-new").locale, "tr")
        row = (self.db.session.query(AuditLog).filter(AuditLog.action == "user_locale_change")
               .order_by(AuditLog.id.desc()).first())
        self.assertIsNotNone(row)
        self.assertEqual((row.detail, str(row.target_id)), ("default -> tr", "lp-new"))
        # The page is now in the chosen language, and a new session is not asked again.
        fresh = self.app.test_client()
        self._login("lp-new", fresh)
        html = self._get(client=fresh).data.decode()
        self.assertIn('<html lang="tr">', html)
        self.assertNotIn("data-locale-prompt-src", html)
        self.assertEqual(self._fragment(client=fresh).status_code, 204)

    def test_save_returns_to_the_page_the_dialog_was_opened_on_with_its_query(self):
        # initLocalePrompt fills `next` with location.pathname + location.search.
        self._login("lp-new")
        nxt = "/findings?status=all&severity=High"
        resp = self.client.post("/preferences/locale", data={"locale": "tr", "next": nxt})
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith(nxt), resp.headers["Location"])

    def test_save_never_follows_an_off_site_next(self):
        self._login("lp-new")
        for evil in ("//evil.com/x", "/\\evil.com", "https://evil.com", "/\t/evil.com"):
            with self.subTest(next=evil):
                resp = self.client.post("/preferences/locale", data={"locale": "tr", "next": evil})
                self.assertEqual(resp.status_code, 302)
                self.assertNotIn("evil.com", resp.headers["Location"])

    def test_saving_english_is_a_choice_too(self):
        self._login("lp-new")
        self.client.post("/preferences/locale", data={"locale": "en"})
        self.assertEqual(self._user("lp-new").locale, "en")
        fresh = self.app.test_client()
        self._login("lp-new", fresh)
        self.assertNotIn("data-locale-prompt-src", self._get(client=fresh).data.decode())

    def test_the_form_posts_what_the_selector_accepts(self):
        self._login("lp-new")
        html = self._fragment(accept="en-US").data.decode()
        from services.locale_service import SUPPORTED_LOCALES
        self.assertEqual(sorted(re.findall(r'name="locale" value="(\w+)"', html)), sorted(SUPPORTED_LOCALES))
        # An unsupported code is refused by the same route, and nothing is stored.
        self.assertEqual(self.client.post("/preferences/locale", data={"locale": "de"}).status_code, 400)
        self.assertIsNone(self._user("lp-new").locale)

    # --- close -------------------------------------------------------------------------------------------------

    def test_closed_stays_closed_in_the_session_and_returns_in_a_new_one(self):
        self._login("lp-new")
        self.assertIn(PLACEHOLDER, self._get().data.decode())
        # Closing sends nothing; the next page views of the same session are quiet and nothing is stored.
        for _ in range(3):
            self.assertNotIn(PLACEHOLDER, self._get().data.decode())
        self.assertIsNone(self._user("lp-new").locale)
        fresh = self.app.test_client()
        self._login("lp-new", fresh)
        self.assertIn(PLACEHOLDER, self._get(client=fresh).data.decode())

    def test_closed_is_per_user_and_logout_clears_it(self):
        self._login("lp-new")
        self.assertIn(PLACEHOLDER, self._get().data.decode())
        # Another user signing in on the same browser session is still asked.
        self._login("lp-new2")
        self.assertIn(PLACEHOLDER, self._get().data.decode())
        self.assertNotIn(PLACEHOLDER, self._get().data.decode())
        with self.client.session_transaction() as sess:
            self.assertEqual(sess["locale_prompt_closed_for"], "lp-new2")
        self._fresh()
        self.client.post("/auth/logout")
        with self.client.session_transaction() as sess:
            self.assertNotIn("locale_prompt_closed_for", sess)
        self._login("lp-new")
        self.assertIn(PLACEHOLDER, self._get().data.decode())

    # --- where it never shows ----------------------------------------------------------------------------------

    def test_never_on_api_routes(self):
        page = (b"<html><body data-app-shell><main>probe</main></body></html>")
        for endpoint in ("probe.page", "api_v2.probe", "api.probe", "api_v3.probe", "manual_scans.submit_report"):
            path = "/__probe/" + endpoint.replace(".", "_")
            if endpoint not in self.app.view_functions:
                self.app.add_url_rule(path, endpoint=endpoint, view_func=lambda: (page, 200, {"Content-Type": "text/html"}))
        self._login("lp-new")
        control = self._get("/__probe/probe_page")
        self.assertIn(PLACEHOLDER, control.data.decode())      # the probe itself is a page the dialog may take
        for endpoint in ("api_v2.probe", "api.probe", "api_v3.probe"):
            with self.subTest(endpoint=endpoint):
                client = self.app.test_client()
                self._login("lp-new", client)
                resp = self._get("/__probe/" + endpoint.replace(".", "_"), client=client)
                self.assertEqual(resp.status_code, 200)
                self.assertNotIn(b"data-locale-prompt-src", resp.data)
        # A real API route: JSON, no placeholder, and the session is not used up.
        client = self.app.test_client()
        self._login("lp-new", client)
        resp = self._get("/api/v2/findings", client=client)
        self.assertNotIn(b"data-locale-prompt-src", resp.data)

    def test_never_on_errors_redirects_posts_or_fragments(self):
        self._login("lp-new")
        missing = self._get("/no-such-page-at-all")
        self.assertEqual(missing.status_code, 404)
        self.assertNotIn(b"data-locale-prompt-src", missing.data)
        self._fresh()
        post = self.client.post(PAGE)
        self.assertNotIn(b"data-locale-prompt-src", post.data)
        xhr = self._get(headers={"X-Requested-With": "XMLHttpRequest"})
        self.assertNotIn(b"data-locale-prompt-src", xhr.data)
        self._fresh()
        redirect = self.client.post("/preferences/locale", data={"locale": ""})
        self.assertEqual(redirect.status_code, 302)
        # None of those used up the session: the first real page still gets it.
        self.assertIn(PLACEHOLDER, self._get().data.decode())

    def test_never_on_the_login_and_logout_flow(self):
        from routes.locale_prompt import EXCLUDED_ENDPOINTS
        for endpoint in ("auth.login", "auth.callback", "auth.dev_login", "auth.logout",
                         "locale_prompt.fragment", "whats_new.window", "static",
                         "userdocs.home", "userdocs.page", "userdocs.offline_zip"):
            self.assertIn(endpoint, EXCLUDED_ENDPOINTS)

    # --- no stacked dialogs ------------------------------------------------------------------------------------

    def test_whats_new_waits_for_the_next_page_view(self):
        self._set_user("lp-new", whats_new_dismissed_version=None)
        self._login("lp-new")
        first = self._get().data.decode()
        self.assertIn(PLACEHOLDER, first)
        self.assertNotIn(WN_SRC, first)
        with self.client.session_transaction() as sess:
            self.assertNotIn("whats_new_shown_for", sess)
        second = self._get().data.decode()
        self.assertNotIn(PLACEHOLDER, second)
        self.assertIn(WN_SRC, second)

    def test_a_hint_waits_too(self):
        self._login("lp-new")
        first = self._get("/findings").data.decode()
        self.assertIn(PLACEHOLDER, first)
        self.assertNotIn(HINT_SRC, first)
        self.assertIn(HINT_SRC, self._get("/findings").data.decode())

    def test_the_prompt_handler_runs_before_the_whats_new_and_hint_ones(self):
        """Flask runs after-request handlers in reverse registration order (routes/locale_prompt.py)."""
        funcs = [getattr(f, "func", f) for f in self.app.after_request_funcs[None]]
        names = [f.__module__ + "." + f.__name__ for f in funcs]
        prompt = names.index("routes.locale_prompt.add_placeholder")
        self.assertGreater(prompt, names.index("routes.whats_new.add_window"))
        self.assertGreater(prompt, names.index("routes.hints.add_placeholder"))


if __name__ == "__main__":
    unittest.main()
