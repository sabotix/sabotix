"""I18N-01: which locale a request renders in, the user's choice, DEFAULT_LOCALE, ldate.

The catalog is empty at this stage, so these tests observe the *selected*
locale (``<html lang>``, ``get_locale()``) rather than translated text.
"""
import os
import sys
import unittest
from datetime import date, datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class LocaleTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from models import db
        from models.dashboard import User
        from services.branding_service import BrandingService
        self.db = db
        self.admin = User(id="admin1", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        self.sec_admin = User(id="secadmin1", name="Sec Admin", email="secadmin@test.com")
        self.sec_admin.role = "sec_admin"
        self.user = User(id="user1", name="Plain", email="user@test.com")
        self.user.role = "user"
        db.session.add_all([self.admin, self.sec_admin, self.user])
        db.session.commit()
        BrandingService.invalidate_cache()

    def tearDown(self):
        from services.branding_service import BrandingService
        BrandingService.invalidate_cache()
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers ---------------------------------------------------------

    def _login_as(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True

    def _set_default(self, value):
        from services.branding_service import BrandingService
        self.app.config["SETTINGS_SERVICE"].set("DEFAULT_LOCALE", value)
        BrandingService.invalidate_cache()

    def _set_user_locale(self, user, value):
        user.locale = value
        self.db.session.commit()

    def _selected_for(self, user, path="/"):
        """select_locale() inside a request to *path* made by *user* (None = anonymous)."""
        from flask_login import login_user
        from services.locale_service import select_locale
        with self.app.test_request_context(path):
            if user is not None:
                login_user(user)
            return select_locale()

    def _html_lang(self, resp):
        import re
        m = re.search(r'<html lang="([^"]*)"', resp.get_data(as_text=True))
        return m.group(1) if m else None


class TestSelectionChain(LocaleTestCase):

    def test_user_choice_wins(self):
        self._set_default("en")
        self._set_user_locale(self.user, "tr")
        self.assertEqual(self._selected_for(self.user), "tr")

    def test_null_choice_follows_default(self):
        self._set_default("tr")
        self.assertIsNone(self.user.locale)
        self.assertEqual(self._selected_for(self.user), "tr")

    def test_no_choice_and_no_setting_is_english(self):
        os.environ.pop("DEFAULT_LOCALE", None)
        try:
            from services.branding_service import BrandingService
            BrandingService.invalidate_cache()
            self.assertEqual(self._selected_for(self.user), "en")
        finally:
            os.environ["DEFAULT_LOCALE"] = "en"

    def test_unsupported_setting_falls_back_to_english(self):
        self._set_default("de")
        self.assertEqual(self._selected_for(self.user), "en")

    def test_anonymous_request_uses_default(self):
        self._set_default("tr")
        self.assertEqual(self._selected_for(None, "/auth/login"), "tr")

    def test_api_is_always_english(self):
        self._set_default("tr")
        self._set_user_locale(self.user, "tr")
        import re
        from flask import request
        from services.locale_service import API_BLUEPRINTS, select_locale
        from flask_login import login_user
        seen = set()
        for rule in self.app.url_map.iter_rules():
            bp = rule.endpoint.rsplit(".", 1)[0] if "." in rule.endpoint else None
            if bp not in API_BLUEPRINTS or bp in seen:
                continue
            seen.add(bp)
            path = re.sub(r"<[^>]+>", "1", rule.rule)
            method = sorted(rule.methods - {"HEAD", "OPTIONS"})[0]
            with self.subTest(blueprint=bp, path=path):
                with self.app.test_request_context(path, method=method):
                    self.assertEqual(request.blueprint, bp)
                    login_user(self.user)
                    self.assertEqual(select_locale(), "en")
        self.assertEqual(seen, set(API_BLUEPRINTS))
        # Sanity: the same user outside the API gets their choice.
        self.assertEqual(self._selected_for(self.user, "/"), "tr")

    def test_manual_scan_callback_is_english(self):
        from services.locale_service import API_ENDPOINTS, select_locale
        from flask import request
        self._set_default("tr")
        rule = next(r for r in self.app.url_map.iter_rules() if r.endpoint in API_ENDPOINTS)
        path = rule.rule.replace("<int:job_id>", "1").replace("<job_id>", "1")
        import re
        path = re.sub(r"<[^>]+>", "1", path)
        with self.app.test_request_context(path, method="POST"):
            self.assertIn(request.endpoint, API_ENDPOINTS)
            self.assertEqual(select_locale(), "en")

    def test_app_context_without_request_uses_default(self):
        from services.locale_service import select_locale
        self._set_default("tr")
        self.assertEqual(select_locale(), "tr")

    def test_normalize(self):
        from services.locale_service import normalize_locale
        self.assertEqual(normalize_locale(" TR "), "tr")
        self.assertEqual(normalize_locale("tr_TR"), "tr")
        self.assertEqual(normalize_locale("tr-TR"), "tr")
        self.assertIsNone(normalize_locale("de"))
        self.assertIsNone(normalize_locale(""))
        self.assertIsNone(normalize_locale(None))

    def test_page_html_lang_follows_choice(self):
        self._set_default("en")
        self._set_user_locale(self.admin, "tr")
        self._login_as(self.admin)
        resp = self.client.get("/config/settings/application")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self._html_lang(resp), "tr")


class TestPreferenceEndpoint(LocaleTestCase):

    def test_anonymous_is_sent_to_login(self):
        resp = self.client.post("/preferences/locale", data={"locale": "tr"})
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/auth/login", resp.headers["Location"])

    def test_post_without_csrf_is_rejected(self):
        self.app.config["WTF_CSRF_ENABLED"] = True
        try:
            self._login_as(self.user)
            resp = self.client.post("/preferences/locale", data={"locale": "tr"})
            self.assertEqual(resp.status_code, 400)
        finally:
            self.app.config["WTF_CSRF_ENABLED"] = False
        self.db.session.refresh(self.user)
        self.assertIsNone(self.user.locale)

    def test_unsupported_locale_is_400(self):
        self._login_as(self.user)
        for value in ("de", "tr_TR", "xx"):
            with self.subTest(value=value):
                resp = self.client.post("/preferences/locale", data={"locale": value})
                self.assertEqual(resp.status_code, 400)

    def test_choice_is_stored_and_used_by_next_page(self):
        self._login_as(self.admin)
        resp = self.client.post("/preferences/locale",
                                data={"locale": "tr", "next": "/config/settings/application"})
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith("/config/settings/application"))
        self.db.session.refresh(self.admin)
        self.assertEqual(self.admin.locale, "tr")
        page = self.client.get("/config/settings/application")
        self.assertEqual(self._html_lang(page), "tr")

    def test_empty_value_resets_to_default(self):
        self._set_user_locale(self.user, "tr")
        self._login_as(self.user)
        self.client.post("/preferences/locale", data={"locale": ""})
        self.db.session.refresh(self.user)
        self.assertIsNone(self.user.locale)

    def test_next_must_be_a_same_site_path(self):
        self._login_as(self.user)
        # The route uses utils.safe_redirect.safe_local_path, not a copy of its rules.
        evils = ("//evil.com", "//evil.com/path", "https://evil.com", "http://evil.com/x", "/\\evil.com",
                 "/\\/evil.com", "\\\\evil.com", "/\t/evil.com", "/\n/evil.com", "/\r\n/evil.com",
                 "/\x00/evil.com", "/\x7f/evil.com", "javascript:alert(1)", "evil.com", "",
                 "/" + "//" * 3000 + "evil.com", "\\evil.com" * 500)
        for evil in evils:
            with self.subTest(next=evil[:40]):
                resp = self.client.post("/preferences/locale", data={"locale": "en", "next": evil})
                self.assertEqual(resp.status_code, 302)
                location = resp.headers["Location"]
                self.assertNotIn("evil.com", location)
                self.assertTrue(location == "/" or location.endswith("://localhost/"), location)

    def test_next_with_a_query_string_and_fragment_is_followed(self):
        self._login_as(self.user)
        for good in ("/findings?status=all", "/findings?severity=High,Critical&page=2", "/finding/42#threat"):
            with self.subTest(next=good):
                resp = self.client.post("/preferences/locale", data={"locale": "en", "next": good})
                self.assertEqual(resp.status_code, 302)
                self.assertTrue(resp.headers["Location"].endswith(good), resp.headers["Location"])

    def test_change_is_audited(self):
        from models.dashboard import AuditLog
        self._login_as(self.user)
        self.client.post("/preferences/locale", data={"locale": "tr"})
        row = (self.db.session.query(AuditLog)
               .filter(AuditLog.action == "user_locale_change")
               .order_by(AuditLog.id.desc()).first())
        self.assertIsNotNone(row)
        self.assertEqual(row.detail, "default -> tr")
        self.assertEqual(str(row.target_id), "user1")

    def _base_page_for(self, user):
        from flask import render_template
        from flask_login import login_user
        with self.app.test_request_context("/"):
            login_user(user)
            return render_template("base.html")

    def test_selector_is_shown_to_every_signed_in_user(self):
        self._login_as(self.admin)
        admin_page = self.client.get("/config/settings/application").get_data(as_text=True)
        self.assertIn('action="/preferences/locale"', admin_page)
        self.assertIn(">Türkçe<", admin_page)
        for user in (self.sec_admin, self.user):
            with self.subTest(role=user.role):
                self.assertIn('action="/preferences/locale"', self._base_page_for(user))

    def test_opening_the_selector_switches_no_one(self):
        """Showing the selector to everyone changes nobody's language: without a choice of their own a user follows
        DEFAULT_LOCALE, which is English unless an admin sets it (the production value is the user's decision)."""
        import re
        os.environ.pop("DEFAULT_LOCALE", None)
        try:
            from services.branding_service import BrandingService
            BrandingService.invalidate_cache()
            page = self._base_page_for(self.user)
            self.assertIn('<html lang="en"', page)
            default_option = re.search(r'<button type="submit" name="locale" value="" class="([^"]*)"[^>]*>([^<]*)<',
                                       page)
            self.assertIsNotNone(default_option)
            self.assertIn('active', default_option.group(1))
            self.assertEqual(default_option.group(2), 'Default (English)')
            self.db.session.refresh(self.user)
            self.assertIsNone(self.user.locale, 'rendering the selector must not store a choice')
        finally:
            os.environ["DEFAULT_LOCALE"] = "en"


class TestDefaultLocaleSetting(LocaleTestCase):

    def test_admin_saves_default(self):
        self._login_as(self.admin)
        resp = self.client.post("/config/settings/update", data={
            "active_category": "application", "DEFAULT_LOCALE": "tr"})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.app.config["SETTINGS_SERVICE"].get("DEFAULT_LOCALE"), "tr")
        # A user who never chose follows it on the next request.
        self.assertEqual(self._selected_for(self.user), "tr")

    def test_invalid_default_is_not_saved(self):
        self._set_default("en")
        self._login_as(self.admin)
        resp = self.client.post("/config/settings/update", data={
            "active_category": "application", "DEFAULT_LOCALE": "xx"}, follow_redirects=True)
        self.assertEqual(self.app.config["SETTINGS_SERVICE"].get("DEFAULT_LOCALE"), "en")
        self.assertIn("Default language must be one of", resp.get_data(as_text=True))

    def test_sec_admin_cannot_change_default(self):
        self._set_default("en")
        self._login_as(self.sec_admin)
        self.client.post("/config/settings/update", data={
            "active_category": "ai-review", "DEFAULT_LOCALE": "tr"})
        self.assertEqual(self.app.config["SETTINGS_SERVICE"].get("DEFAULT_LOCALE"), "en")

    def test_settings_page_renders_the_select(self):
        self._login_as(self.admin)
        page = self.client.get("/config/settings/application").get_data(as_text=True)
        self.assertIn('name="DEFAULT_LOCALE"', page)
        self.assertIn('<option value="tr"', page)

    def test_old_shaped_cache_entry_falls_back(self):
        from services.branding_service import _CTX_KEY
        from services.locale_service import default_locale
        cache = self.app.config["CACHE"]
        cache.set(_CTX_KEY, {"site_name": "X", "header_html": None, "footer_html": None,
                             "has_custom_logo": False, "has_custom_favicon": False})
        self.assertEqual(default_locale(), "en")

    def test_new_default_applies_after_save(self):
        from services.locale_service import default_locale
        self._set_default("en")
        self.assertEqual(default_locale(), "en")
        self._set_default("tr")
        self.assertEqual(default_locale(), "tr")


class TestMigration(LocaleTestCase):

    def test_migration_135_adds_column_and_is_rerunnable(self):
        from sqlalchemy import text
        from services.migration_service import _migrate_135_add_user_locale
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE dashboard_user DROP COLUMN locale"))
        _migrate_135_add_user_locale(self.app)
        _migrate_135_add_user_locale(self.app)
        with self.db.engine.connect() as conn:
            cols = conn.execute(text(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = 'dashboard_user'"
            )).scalars().all()
        self.assertIn("locale", cols)


class TestFormatting(LocaleTestCase):

    def _in_locale(self, code, fn):
        from flask_babel import force_locale
        with self.app.test_request_context("/"):
            with force_locale(code):
                return fn()

    def test_ldate_keeps_naive_wall_clock(self):
        from services.locale_service import format_ldate
        out = self._in_locale("en", lambda: format_ldate(datetime(2026, 9, 27, 21, 30), "yMMMdHm"))
        self.assertIn("21:30", out)
        self.assertIn("Sep 27, 2026", out)

    def test_ldate_keeps_istanbul_time_after_utc_to_ist(self):
        from services.locale_service import format_ldate
        to_ist = self.app.jinja_env.filters["utc_to_ist"]
        aware = to_ist(datetime(2026, 9, 27, 21, 30))
        out = self._in_locale("en", lambda: format_ldate(aware, "yMMMdHm"))
        self.assertIn("00:30", out)
        self.assertIn("Sep 28, 2026", out)

    def test_ldate_turkish(self):
        from services.locale_service import format_ldate
        self.assertEqual(self._in_locale("tr", lambda: format_ldate(date(2026, 9, 27))), "27 Eyl 2026")
        self.assertEqual(self._in_locale("tr", lambda: format_ldate(date(2026, 9, 1), "yMMMM")), "Eylül 2026")

    def test_ldate_empty_and_string(self):
        from services.locale_service import format_ldate
        self.assertEqual(format_ldate(None), "")
        self.assertEqual(format_ldate(""), "")
        self.assertEqual(format_ldate("N/A"), "N/A")

    def test_upper_locale(self):
        from services.locale_service import upper_locale
        self.assertEqual(self._in_locale("tr", lambda: upper_locale("istanbul ılık")), "İSTANBUL ILIK")
        self.assertEqual(self._in_locale("en", lambda: upper_locale("istanbul ılık")), "ISTANBUL ILIK")
        self.assertEqual(upper_locale(None), "")

    def test_gettext_and_ldate_in_a_context_free_macro(self):
        """Macros are imported without context; _ and |ldate must still resolve there."""
        from jinja2 import ChoiceLoader, DictLoader
        env = self.app.jinja_env.overlay(loader=ChoiceLoader([
            DictLoader({"m.html": "{% macro t(d) %}{{ _('Save') }}|{{ d|ldate('yMMMd') }}{% endmacro %}"}),
            self.app.jinja_env.loader,
        ]))
        tmpl = env.from_string("{% from 'm.html' import t %}{{ t(d) }}")
        from flask_babel import force_locale
        # App context only: the condition macro unit tests render under.
        with force_locale("tr"):
            self.assertEqual(tmpl.render(d=date(2026, 9, 27)), "Kaydet|27 Eyl 2026")


if __name__ == "__main__":
    unittest.main()
