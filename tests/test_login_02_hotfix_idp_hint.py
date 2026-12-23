"""The sign-in page's buttons and the `KEYCLOAK_IDP_HINT` setting (LOGIN-02 hotfix 0.8.3, reshaped by LOGIN-04).

No e-mail field; "Continue" goes straight to the identity provider (`kc_idp_hint=<alias>`); "Other sign-in options"
and "Sign in with a different account" start the same flow with an **empty** `kc_idp_hint=` (LOGIN-04 D1a); the
setting is "an alias or empty", with no lookup through the admin API (D2a). The deployment-shape matrix is
tests/test_login_shapes.py; this file keeps the page, the setting and the events.

The Keycloak client is replaced as a whole (`routes.auth.oauth`), as in test_login_02_page.py; the fake
`authorize_redirect` puts the authorization parameters on its URL. Nothing here talks to a Keycloak.
"""
import logging
import os
import re
import sys
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlencode, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

AUTHORIZE = "https://sign-in.example/auth"


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        # LOGIN-04: the sign-in path asks nothing of the admin API; a Keycloak service that explodes proves it.
        self.keycloak = MagicMock()
        self.keycloak.list_identity_providers.side_effect = AssertionError("the sign-in path asked the admin API")
        self.app.config["KEYCLOAK_SERVICE"] = self.keycloak

        from flask import redirect as flask_redirect
        self.oauth = MagicMock()
        self.oauth.keycloak.authorize_redirect.side_effect = (
            lambda uri, **kw: flask_redirect(AUTHORIZE + ("?" + urlencode(kw) if kw else "")))
        self.patcher = patch("routes.auth.oauth", self.oauth)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        from models import db
        db.session.remove()
        self.ctx.pop()

    def _set_hint(self, value):
        from services.settings_service import SettingsService
        SettingsService().set("KEYCLOAK_IDP_HINT", value)

    def _start(self, **form):
        res = self.client.post("/auth/login", data=form)
        self.assertEqual(res.status_code, 302)
        location = res.headers["Location"]
        self.assertTrue(location.startswith(AUTHORIZE), location)
        return parse_qs(urlsplit(location).query, keep_blank_values=True)

    def _page(self):
        res = self.client.get("/auth/login")
        self.assertEqual(res.status_code, 200)
        return res.get_data(as_text=True)


class NoEmailFieldTestCase(_Base):

    def test_the_page_has_no_email_field(self):
        html = self._page()
        self.assertNotIn('name="email"', html)
        self.assertNotIn('type="email"', html)
        self.assertNotIn("Only pre-fills the sign-in form", html)

    def test_a_posted_email_is_ignored(self):
        # A page loaded before the deploy still posts the field: valid, invalid or hostile, it starts the sign-in
        # and is never sent on.
        for value in ("someone@example.com", "a@b", '"><script>alert(1)</script>', "x" * 300):
            with self.subTest(value=value):
                params = self._start(email=value)
                self.assertNotIn("login_hint", params)
                self.assertNotIn(value, repr(params))

    def test_the_login_hint_helpers_are_gone(self):
        import routes.auth as auth
        self.assertFalse(hasattr(auth, "_valid_login_hint"))


class HintTestCase(_Base):

    def test_the_setting_is_sent_as_kc_idp_hint(self):
        self._set_hint("gitlab")
        self.assertEqual(self._start().get("kc_idp_hint"), ["gitlab"])

    def test_empty_and_none_send_no_hint(self):
        for value in ("", "none", "NONE", " None "):
            with self.subTest(value=value):
                self._set_hint(value)
                self.assertNotIn("kc_idp_hint", self._start())

    def test_the_sign_in_path_never_asks_the_admin_api(self):
        # LOGIN-04 D2a: no auto-detect. The lookup and its cache are gone from the code, not only switched off.
        from services import login_idp_hint
        from services.keycloak_service import KeycloakService
        self.assertFalse(hasattr(KeycloakService, "list_identity_providers"))
        for name in ("_detected_alias", "_lookup", "DETECTED_CACHE_KEY", "DETECTED_TTL", "FAILED_TTL"):
            self.assertFalse(hasattr(login_idp_hint, name), name)
        self._set_hint("")
        self._start()
        self._set_hint("gitlab")
        self._start()
        self.keycloak.list_identity_providers.assert_not_called()

    def test_an_invalid_configured_alias_is_refused(self):
        # The registry refuses it on save; a value from the environment is checked again where it is used.
        for value in ("git lab", 'gitlab"><script>alert(1)</script>', "a/b", "x" * 256, "gitlab&prompt=none"):
            with self.subTest(value=value):
                with patch.dict(os.environ, {"KEYCLOAK_IDP_HINT": value}):
                    with self.assertLogs("services.login_idp_hint", level="WARNING") as logs:
                        params = self._start()
                self.assertNotIn("kc_idp_hint", params)
                self.assertNotIn("prompt", params)
                self.assertNotIn(value, "\n".join(logs.output))

    def test_a_settings_read_that_fails_means_no_hint(self):
        from services.login_idp_hint import resolve_idp_hint
        settings = MagicMock()
        settings.get.side_effect = RuntimeError("database away")
        with self.assertLogs("services.login_idp_hint", level="WARNING") as logs:
            self.assertIsNone(resolve_idp_hint(settings=settings))
        self.assertNotIn("database away", "\n".join(logs.output))
        settings = MagicMock()
        settings.get.return_value = "gitlab"
        self.assertEqual(resolve_idp_hint(settings=settings), "gitlab")


class OtherOptionsTestCase(_Base):

    def test_the_page_offers_other_sign_in_options_only_with_a_hint(self):
        # LOGIN-04 P1-4: without a hint Continue already shows the sign-in service's page; a second button that does
        # the same would only puzzle (the LDAP-only realm).
        self._set_hint("gitlab")
        html = self._page()
        self.assertIn("Other sign-in options", html)
        self.assertRegex(html, r'<button type="submit" name="other" value="1"[^>]*>')
        self._set_hint("")
        html = self._page()
        self.assertNotIn("Other sign-in options", html)
        self.assertNotIn('name="other"', html)
        self.assertIn("Continue", html)

    def test_other_options_send_the_empty_hint(self):
        # LOGIN-04 D1a: `kc_idp_hint=` with an empty value makes Keycloak's Identity Provider Redirector show the
        # realm's own page instead of its default provider; a realm without a Redirector ignores it.
        self._set_hint("gitlab")
        params = self._start(other="1")
        self.assertEqual(params.get("kc_idp_hint"), [""])
        self.assertNotIn("prompt", params)
        self.assertEqual(self._start().get("kc_idp_hint"), ["gitlab"])

    def test_the_deactivated_state_keeps_its_one_button_and_sends_the_empty_hint(self):
        self._set_hint("gitlab")
        with self.client.session_transaction() as sess:
            sess["login_notice"] = {"state": "deactivated"}
        html = self._page()
        self.assertNotIn("Other sign-in options", html)
        self.assertIn('name="switch" value="1"', html)
        params = self._start(switch="1")
        self.assertEqual(params.get("kc_idp_hint"), [""])
        self.assertNotIn("prompt", params, "no prompt=login any more (LOGIN-04 D3a)")

    def test_csrf_is_required_for_continue_and_other_options(self):
        self._set_hint("gitlab")
        self.app.config["WTF_CSRF_ENABLED"] = True
        try:
            for form in ({}, {"other": "1"}, {"switch": "1"}):
                with self.subTest(form=form):
                    res = self.client.post("/auth/login", data=form)
                    self.assertEqual(res.status_code, 400)
            self.oauth.keycloak.authorize_redirect.assert_not_called()
            token = re.search(r'name="csrf_token" value="([^"]+)"', self._page()).group(1)
            self.assertEqual(self._start(csrf_token=token).get("kc_idp_hint"), ["gitlab"])
            self.assertEqual(self._start(csrf_token=token, other="1").get("kc_idp_hint"), [""])
        finally:
            self.app.config["WTF_CSRF_ENABLED"] = False


class EventsUnchangedTestCase(_Base):

    def test_siem_ids_are_unchanged(self):
        from services.siem_service import AUDIT_EVENT_IDS
        self.assertEqual((AUDIT_EVENT_IDS["login"], AUDIT_EVENT_IDS["logout"], AUDIT_EVENT_IDS["login_blocked"]),
                         ("1010", "1011", "1016"))

    def test_continue_writes_no_audit_row_and_the_callback_still_does(self):
        from models import AuditLog, User, db
        self._set_hint("gitlab")
        self._start()
        self._start(other="1")
        self.assertEqual(AuditLog.query.count(), 0)
        self.oauth.keycloak.authorize_access_token.return_value = {
            "id_token": "fake-id-token",
            "userinfo": {"sub": "kc-hotfix", "preferred_username": "hot", "email": "hot.fix@example.com",
                         "name": "Hot Fix", "groups": []},
        }
        self.assertEqual(self.client.get("/auth/callback").status_code, 302)
        self.assertEqual([row.action for row in AuditLog.query.all()], ["login"])
        user = db.session.get(User, "kc-hotfix")
        user.role = "deactivated"
        db.session.commit()
        self.client.post("/auth/logout")
        self.client.get("/auth/callback")
        # LOGIN-07-F3: the refused sign-in matched an existing account by an e-mail the token does not mark as
        # verified, so LOGIN-08 step 1 records it too (source "Refused sign-in"). ACCESS-S3: a deactivated account's
        # session is anonymous from the next request on, so the logout above has no signed-in user and writes no
        # logout row.
        self.assertEqual(sorted(row.action for row in AuditLog.query.all()),
                         ["login", "login_blocked", "login_email_unverified_match"])


class SettingTestCase(_Base):

    def test_the_registry_spec(self):
        from services import setting_registry as registry
        spec = registry.spec_for("KEYCLOAK_IDP_HINT")
        self.assertIsNotNone(spec)
        self.assertEqual(spec.default, "")
        self.assertEqual(spec.group, ("authentication", "Sign-in"))
        self.assertEqual(spec.edit_role, registry.ADMIN)
        self.assertEqual(spec.invalidates, (), "no cached lookup to drop any more")
        self.assertFalse(hasattr(registry, "IDP_HINT_DETECTED_CACHE_KEY"))
        # `none` (0.8.3's "no hint") is stored as empty: one spelling for one meaning.
        for value, expected in (("", ""), ("gitlab", "gitlab"), (" none ", ""), ("NONE", ""),
                                ("my-idp_2.prod", "my-idp_2.prod")):
            with self.subTest(value=value):
                self.assertEqual(registry.parse(spec, value), expected)
        for value in ("git lab", "a/b", '"><script>', "x" * 256, "gitlab&x=1", "é"):
            with self.subTest(value=value):
                with self.assertRaises(registry.SettingValueError):
                    registry.parse(spec, value)
        self.assertNotIn("found automatically", str(spec.help))
        self.assertNotIn("view-identity-providers", str(spec.help))

    def _admin(self, role="admin"):
        from models import User, db
        user = User(f"hint-{role}", "Hint Admin", f"{role}@hint.test")
        user.role = role
        db.session.add(user)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = user.id
            sess["_fresh"] = True

    def test_the_authentication_tab_shows_and_saves_it(self):
        self._admin()
        html = self.client.get("/config/settings/authentication").get_data(as_text=True)
        self.assertIn('data-setting="KEYCLOAK_IDP_HINT"', html)
        self.assertIn('value="authentication|Sign-in"', html)
        res = self.client.post("/config/settings/registry/save", data={
            "group": "authentication|Sign-in", "KEYCLOAK_IDP_HINT": "gitlab", "original__KEYCLOAK_IDP_HINT": ""})
        self.assertEqual(res.status_code, 302)
        from services.settings_service import SettingsService
        self.assertEqual(SettingsService().get("KEYCLOAK_IDP_HINT"), "gitlab")
        res = self.client.post("/config/settings/registry/save", data={
            "group": "authentication|Sign-in", "KEYCLOAK_IDP_HINT": "bad alias",
            "original__KEYCLOAK_IDP_HINT": "gitlab"})
        self.assertEqual(SettingsService().get("KEYCLOAK_IDP_HINT"), "gitlab")
        self.client.post("/config/settings/registry/save", data={
            "group": "authentication|Sign-in", "KEYCLOAK_IDP_HINT": "none", "original__KEYCLOAK_IDP_HINT": "gitlab"})
        self.assertEqual(SettingsService().get("KEYCLOAK_IDP_HINT", "unset"), "", "`none` is stored as empty")

    def test_a_security_admin_cannot_change_it(self):
        self._admin("sec_admin")
        self.client.post("/config/settings/registry/save", data={
            "group": "authentication|Sign-in", "KEYCLOAK_IDP_HINT": "gitlab", "original__KEYCLOAK_IDP_HINT": ""})
        from services.settings_service import SettingsService
        self.assertFalse(SettingsService().get("KEYCLOAK_IDP_HINT"))


if __name__ == "__main__":
    unittest.main()
