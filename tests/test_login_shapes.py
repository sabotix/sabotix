"""LOGIN-04: the deployment-shape matrix of the sign-in flow (internal plan LOGIN-04).

Every sign-in goes through Keycloak; the dashboard never collects identity input. One class per shape, so a reviewer
sees in one file what Continue, "Other sign-in options", "Sign in with a different account", the sign-out and the
refused person do in each. A new shape or a new parameter sent to Keycloak gets a row here first.

Shapes: (a) one brokered identity provider (production: GitLab); (b) LDAP, Active Directory or Kerberos federation
only; (c) several providers; (d) federation plus a provider; (e) local Keycloak accounts (the break-glass admin);
(f) the configured alias renamed or disabled in Keycloak; (g) a Keycloak-side Identity Provider Redirector with a
default provider. Plus the role mapping both readers share and authlib's own URL building for the empty hint.
LOGIN-06: per shape, a known e-mail arriving with a new Keycloak subject (`sub`) signs in to its own row, whose id never
changes (tests/test_login_06_identity_relink.py has the referencing rows, the sync and the admin API).
LOGIN-08 step 2: that relink needs an e-mail Keycloak marks as verified. Per shape, an unverified (or unmarked) e-mail
with a new subject is refused like a deactivated account, nothing on the row changes, and once an administrator
verifies the address the next sign-in links the row (tests/test_login_08_f1_unverified_relink.py has the rest).

The Keycloak client is a fake that puts the authorization parameters on its URL (test_login_02_hotfix_idp_hint.py);
`RealAuthlibShapeTestCase` uses the real authlib client over made-up metadata. Nothing here talks to a Keycloak; the
Keycloak side of (g) (an empty `kc_idp_hint=` skips the Redirector's default) was walked on a local Keycloak 26.5
(internal review evidence LOGIN-04).
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlencode, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

AUTHORIZE = "https://sign-in.example/realms/app/protocol/openid-connect/auth"
END_SESSION = "https://sign-in.example/realms/app/protocol/openid-connect/logout"


def _token(email, sub=None, groups=(), **claims):
    userinfo = {"sub": sub or f"keycloak-{email}", "preferred_username": (email or "nobody").split("@")[0],
                "email": email, "name": "Shape Tester", "groups": list(groups)}
    userinfo.update(claims)
    return {"id_token": "fake-id-token", "userinfo": userinfo}


class _Shape(unittest.TestCase):
    """A fresh app and database, the Keycloak client replaced, an admin API that must never be asked."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.app.config.pop("KEYCLOAK_LOGOUT_URL", None)
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        self.keycloak = MagicMock()
        self.keycloak.list_identity_providers.side_effect = AssertionError("the sign-in path asked the admin API")
        self.app.config["KEYCLOAK_SERVICE"] = self.keycloak
        from flask import redirect as flask_redirect
        self.oauth = MagicMock()
        self.oauth.keycloak.authorize_redirect.side_effect = (
            lambda uri, **kw: flask_redirect(AUTHORIZE + ("?" + urlencode(kw) if kw else "")))
        self.oauth.keycloak.load_server_metadata.return_value = {"end_session_endpoint": END_SESSION}
        self.patcher = patch("routes.auth.oauth", self.oauth)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        from models import db
        db.session.remove()
        self.ctx.pop()

    # -- helpers ----------------------------------------------------------------------------------------------------

    def hint(self, value):
        from services.settings_service import SettingsService
        SettingsService().set("KEYCLOAK_IDP_HINT", value)

    def start(self, **form):
        """The query of the authorization URL that a button produces (blank values kept)."""
        res = self.client.post("/auth/login", data=form)
        self.assertEqual(res.status_code, 302)
        self.assertTrue(res.headers["Location"].startswith(AUTHORIZE), res.headers["Location"])
        return parse_qs(urlsplit(res.headers["Location"]).query, keep_blank_values=True)

    def page(self):
        res = self.client.get("/auth/login")
        self.assertEqual(res.status_code, 200, "the page never forwards by itself")
        return res.get_data(as_text=True)

    def callback(self, token):
        self.oauth.keycloak.authorize_access_token.return_value = token
        res = self.client.get("/auth/callback")
        self.assertEqual(res.status_code, 302)
        return res.headers["Location"]

    def notice(self):
        with self.client.session_transaction() as sess:
            return sess.get("login_notice")

    def signed_in_user_id(self):
        with self.client.session_transaction() as sess:
            return sess.get("_user_id")

    def assert_end_session(self, location):
        """A redirect to Keycloak's RP-initiated logout with this sign-in's id_token, back to exactly /auth/login."""
        parts = urlsplit(location)
        self.assertEqual(f"{parts.scheme}://{parts.netloc}{parts.path}", END_SESSION, location)
        params = parse_qs(parts.query)
        self.assertEqual(params["id_token_hint"], ["fake-id-token"])
        self.assertEqual(params["post_logout_redirect_uri"], ["http://localhost/auth/login"])

    def assert_new_subject_keeps_the_row(self, email, new_sub, groups=(), role="user"):
        """LOGIN-06: the person signed in before under another subject; the row (and the id everything else stores)
        stays, the new subject is recorded and audited once."""
        from models import User, db
        from models.dashboard import AuditLog
        old_id = f"keycloak-{email}"
        self.callback(_token(email, groups=groups))
        self.client.post("/auth/logout")
        self.page()
        location = self.callback(_token(email, sub=new_sub, groups=groups, email_verified=True))
        self.assertFalse(location.startswith(END_SESSION), location)
        self.assertEqual(self.signed_in_user_id(), old_id)
        db.session.expire_all()
        user = db.session.get(User, old_id)
        self.assertEqual((user.keycloak_subject, user.keycloak_id, user.role), (new_sub, new_sub, role))
        self.assertIsNone(db.session.get(User, new_sub))
        rows = db.session.query(AuditLog).filter_by(action="login_subject_changed").all()
        self.assertEqual([(r.user_id, r.target_id) for r in rows], [(old_id, old_id)])

    def assert_unverified_new_subject_is_refused(self, email, new_sub, groups=(), role="user", claim=False):
        """LOGIN-08 step 2: the same journey with an e-mail Keycloak has not verified (`claim` False, or None for an
        absent claim). Refused and signed out of Keycloak; the row, its subject and its role stay; the page says what
        an administrator can do; once the address is verified in Keycloak the next sign-in links the row (LOGIN-06)."""
        from models import User, db
        from models.dashboard import AuditLog
        old_id = f"keycloak-{email}"
        self.callback(_token(email, groups=groups))
        self.client.post("/auth/logout")
        self.page()
        unverified = {} if claim is None else {"email_verified": claim}
        location = self.callback(_token(email, sub=new_sub, groups=["/admin"], **unverified))
        self.assert_end_session(location)
        self.assertIsNone(self.signed_in_user_id())
        self.assertEqual(self.notice(), {"state": "unverified_email"})
        db.session.expire_all()
        user = db.session.get(User, old_id)
        self.assertEqual((user.keycloak_subject, user.role), (None, role), "nothing on the row changed")
        self.assertIsNone(db.session.get(User, new_sub))
        self.assertEqual(db.session.query(AuditLog).filter_by(action="login_subject_changed").count(), 0)
        html = self.page()
        self.assertIn("E-mail address not verified", html)
        self.assertIn("Sign in with a different account", html)
        self.assertNotIn("Other sign-in options", html)
        self.assert_no_identity_input(html)
        self.assertNotIn("Keycloak", html)
        self.assertEqual(self.start(switch="1")["kc_idp_hint"], [""])
        # The administrator verifies the address in Keycloak: the next sign-in is LOGIN-06's relink.
        self.callback(_token(email, sub=new_sub, groups=groups, email_verified=True))
        self.assertEqual(self.signed_in_user_id(), old_id)
        db.session.expire_all()
        self.assertEqual(db.session.get(User, old_id).keycloak_subject, new_sub)

    def assert_no_identity_input(self, html):
        for field in ('name="email"', 'name="username"', 'name="password"', 'name="login_hint"', 'type="email"',
                      'type="password"'):
            self.assertNotIn(field, html)


class ShapeA_OneBrokeredProvider(_Shape):
    """Production: `KEYCLOAK_IDP_HINT=gitlab`, everyone signs in through the broker."""

    def setUp(self):
        super().setUp()
        self.hint("gitlab")

    def test_continue_goes_straight_to_the_provider(self):
        params = self.start()
        self.assertEqual(params["kc_idp_hint"], ["gitlab"])
        self.assertNotIn("prompt", params)
        self.assertNotIn("login_hint", params)
        self.assertNotIn("ui_locales", params)
        self.keycloak.list_identity_providers.assert_not_called()

    def test_the_page_collects_no_identity_input_and_names_no_provider(self):
        html = self.page()
        self.assert_no_identity_input(html)
        self.assertNotIn("GitLab", html)
        self.assertNotIn("Keycloak", html)
        self.assertIn("Other sign-in options", html)

    def test_other_shows_the_sign_in_services_own_page(self):
        params = self.start(other="1")
        self.assertEqual(params["kc_idp_hint"], [""], "an empty hint: Keycloak's own page, past any Redirector")
        self.assertNotIn("prompt", params)

    def test_a_brokered_user_signs_in_with_the_role_of_their_groups(self):
        from models import User, db
        location = self.callback(_token("dev@example.com", groups=["/product-owner"]))
        self.assertTrue(location.endswith("/home") or location.startswith("/"), location)
        self.assertEqual(self.signed_in_user_id(), "keycloak-dev@example.com")
        self.assertEqual(db.session.get(User, "keycloak-dev@example.com").role, "po")

    def test_sign_out_tells_keycloak_and_warns_about_the_provider(self):
        self.callback(_token("out@example.com"))
        res = self.client.post("/auth/logout")
        self.assert_end_session(res.headers["Location"])
        self.assertEqual(self.notice(), {"state": "signed_out"})
        html = self.page()
        self.assertIn("You are signed out of", html)
        self.assertIn("it may still remember you", html)
        self.assertNotIn("GitLab", html)

    def test_a_deactivated_brokered_user_is_signed_out_of_keycloak_at_once(self):
        from models import User, db
        self.callback(_token("off@example.com"))
        self.client.post("/auth/logout")
        self.page()                                   # consumes the signed-out notice
        db.session.get(User, "keycloak-off@example.com").role = "deactivated"
        db.session.commit()
        location = self.callback(_token("off@example.com"))
        self.assert_end_session(location)
        self.assertIsNone(self.signed_in_user_id())
        self.assertEqual(self.notice(), {"state": "deactivated"})
        html = self.page()
        self.assertIn("Sign in with a different account", html)
        self.assertIn("sign out there first", html)
        self.assertNotIn("Other sign-in options", html)
        # "Sign in with a different account": Keycloak's page, no prompt=login, no alias.
        params = self.start(switch="1")
        self.assertEqual(params["kc_idp_hint"], [""])
        self.assertNotIn("prompt", params)

    def test_a_known_email_with_a_new_brokered_subject_keeps_its_row(self):
        # LOGIN-06: the brokered account was deleted in Keycloak and re-created by the next GitLab sign-in.
        self.assert_new_subject_keeps_the_row("relinked@example.com", "keycloak-recreated", groups=["/product-owner"],
                                              role="po")

    def test_a_deactivated_person_with_a_new_subject_is_still_signed_out_of_keycloak_at_once(self):
        from models import User, db
        self.callback(_token("off2@example.com"))
        self.client.post("/auth/logout")
        self.page()
        db.session.get(User, "keycloak-off2@example.com").role = "deactivated"
        db.session.commit()
        self.assert_end_session(self.callback(_token("off2@example.com", sub="keycloak-recreated-off",
                                                     email_verified=True)))
        self.assertIsNone(self.signed_in_user_id())
        self.assertEqual(self.notice(), {"state": "deactivated"})
        db.session.expire_all()
        self.assertIsNone(db.session.get(User, "keycloak-off2@example.com").keycloak_subject)

    def test_an_unverified_email_with_a_new_brokered_subject_is_refused(self):
        # LOGIN-08 step 2: the provider does not vouch for the address ("Trust Email" off on the identity provider).
        self.assert_unverified_new_subject_is_refused("takeover@example.com", "keycloak-other-account")

    def test_a_deactivated_account_reached_with_an_unverified_new_subject_gets_the_unverified_notice(self):
        # This identity is not shown to be the account's person, so it does not learn that the account is switched off.
        from models import User, db
        self.callback(_token("off3@example.com"))
        self.client.post("/auth/logout")
        self.page()
        db.session.get(User, "keycloak-off3@example.com").role = "deactivated"
        db.session.commit()
        self.assert_end_session(self.callback(_token("off3@example.com", sub="keycloak-stranger")))
        self.assertEqual(self.notice(), {"state": "unverified_email"})
        html = self.page()
        self.assertNotIn("Your account is deactivated", html)
        self.assertNotIn("Signed in, but not allowed in", html)
        self.assertIn("E-mail address not verified", html)

    def test_an_identity_without_an_email_is_refused_and_signed_out_of_keycloak(self):
        from models import User, db
        location = self.callback(_token(None, sub="keycloak-mailless"))
        self.assert_end_session(location)
        self.assertIsNone(self.signed_in_user_id())
        self.assertEqual(self.notice(), {"state": "no_email"})
        self.assertIsNone(db.session.get(User, "keycloak-mailless"))
        self.assertIn("No e-mail address on your account", self.page())


class ShapeB_FederationOnly(_Shape):
    """LDAP, Active Directory or Kerberos: Keycloak's own form is the right page; `KEYCLOAK_IDP_HINT` empty."""

    def test_continue_sends_no_hint_and_other_is_not_drawn(self):
        for value in ("", "none"):
            with self.subTest(value=value):
                self.hint(value)
                params = self.start()
                self.assertNotIn("kc_idp_hint", params)
                self.assertNotIn("prompt", params)
                html = self.page()
                self.assertNotIn("Other sign-in options", html)
                self.assertNotIn('name="other"', html)
                self.assertIn("Continue", html)
                self.assert_no_identity_input(html)
        self.keycloak.list_identity_providers.assert_not_called()

    def test_a_federated_user_gets_the_role_of_a_nested_directory_group(self):
        from models import User, db
        self.hint("")
        self.callback(_token("ldap.user@example.com", groups=["/Company/IT/security-admin", "/Company/Staff"]))
        self.assertEqual(db.session.get(User, "keycloak-ldap.user@example.com").role, "sec_admin")

    def test_a_directory_user_reimported_with_a_new_subject_keeps_its_row(self):
        # LOGIN-06: the federation link was removed and re-synced; Keycloak gives the same directory user a new id.
        self.hint("")
        self.assert_new_subject_keeps_the_row("ldap.again@example.com", "keycloak-reimported",
                                              groups=["/Company/IT/security-admin"], role="sec_admin")

    def test_a_directory_user_reimported_without_a_verified_email_is_refused(self):
        # LOGIN-08 step 2: an LDAP federation without "Trust Email" gives emailVerified false.
        self.hint("")
        self.assert_unverified_new_subject_is_refused("ldap.unverified@example.com", "keycloak-reimported-2",
                                                      groups=["/Company/IT/security-admin"], role="sec_admin")

    def test_the_deactivated_page_still_offers_the_sign_in_services_page(self):
        from models import User, db
        self.hint("")
        self.callback(_token("off@example.com"))
        self.client.post("/auth/logout")
        self.page()
        db.session.get(User, "keycloak-off@example.com").role = "deactivated"
        db.session.commit()
        self.assert_end_session(self.callback(_token("off@example.com")))
        self.assertIn("Sign in with a different account", self.page())
        self.assertEqual(self.start(switch="1")["kc_idp_hint"], [""])


class ShapeC_SeveralProviders(_Shape):
    """Several providers: empty (Keycloak's page is the chooser) or the alias most people use."""

    def test_empty_means_the_chooser_whatever_the_realm_holds(self):
        # D2a: the app does not count the realm's providers; empty is empty.
        self.hint("")
        self.assertNotIn("kc_idp_hint", self.start())
        self.keycloak.list_identity_providers.assert_not_called()

    def test_one_alias_for_most_people_and_other_for_the_rest(self):
        self.hint("azure-ad")
        self.assertEqual(self.start()["kc_idp_hint"], ["azure-ad"])
        self.assertEqual(self.start(other="1")["kc_idp_hint"], [""])
        self.assertIn("Other sign-in options", self.page())


class ShapeD_FederationPlusProvider(_Shape):
    """LDAP staff plus one SAML provider for a partner: the form stays the main way in unless the admin says so."""

    def test_empty_sends_nobody_to_the_single_provider(self):
        # The 0.8.3 auto-detect would have sent everyone to the one provider. Empty now means no hint, full stop.
        self.hint("")
        self.assertNotIn("kc_idp_hint", self.start())
        self.assertNotIn("Other sign-in options", self.page())

    def test_an_explicit_alias_is_the_admins_deliberate_choice(self):
        self.hint("partner-saml")
        self.assertEqual(self.start()["kc_idp_hint"], ["partner-saml"])
        self.assertEqual(self.start(other="1")["kc_idp_hint"], [""])


class ShapeE_LocalAccounts(_Shape):
    """The break-glass admin and KC-01 users: a password at Keycloak's own page, reached through Other."""

    def test_other_reaches_keycloaks_form_and_the_callback_signs_the_local_user_in(self):
        from models import User, db
        self.hint("gitlab")
        self.assertEqual(self.start(other="1")["kc_idp_hint"], [""])
        self.callback(_token("breakglass@example.com", groups=["/admin"]))
        self.assertEqual(db.session.get(User, "keycloak-breakglass@example.com").role, "admin")

    def test_a_local_account_recreated_with_the_same_email_keeps_its_row(self):
        # LOGIN-06: the break-glass account was deleted and created again in Keycloak's admin console.
        self.hint("gitlab")
        self.assert_new_subject_keeps_the_row("breakglass2@example.com", "keycloak-recreated-local",
                                              groups=["/admin"], role="admin")

    def test_a_local_account_recreated_without_a_verified_email_is_refused(self):
        # LOGIN-08 step 2: created again in the admin console without ticking "Email verified"; the claim is absent.
        self.hint("gitlab")
        self.assert_unverified_new_subject_is_refused("breakglass3@example.com", "keycloak-recreated-local-2",
                                                      groups=["/admin"], role="admin", claim=None)

    def test_kc_01_tells_the_admin_how_a_password_user_signs_in(self):
        from flask import g
        from models import User, db
        from services.keycloak_service import ProvisionedUser
        self.hint("gitlab")
        admin = User("kc-admin", "Admin", "admin@example.com")
        admin.role = "admin"
        db.session.add(admin)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = admin.id
            sess["_fresh"] = True
        self.keycloak.create_user.return_value = ProvisionedUser(
            keycloak_id="kc-new", email="new@example.com", name="New Person", role="user", require_otp=False,
            onboarded=False, temporary_password="Temp-Pass-sample")
        res = self.client.post("/config/users/new", data={"email": "new@example.com", "name": "New Person",
                                                          "role": "user"})
        html = res.get_data(as_text=True)
        self.assertEqual(res.status_code, 200)
        sentence = "goes straight to the organisation&#39;s sign-in provider"
        self.assertIn(sentence, html)
        self.assertIn("Other sign-in options", html)
        self.assertIn("Temp-Pass-sample", html, "the one-time password page is still the one shown")
        # Without an alias Continue already shows Keycloak's page: nothing to explain.
        self.hint("")
        res = self.client.post("/config/users/new", data={"email": "new2@example.com", "name": "Second",
                                                          "role": "user"})
        self.assertNotIn(sentence, res.get_data(as_text=True))


class ShapeF_AliasDrift(_Shape):
    """The alias renamed, disabled or made link-only in Keycloak after the setting was written."""

    def test_the_app_still_sends_what_it_was_told(self):
        # Keycloak falls back to its own page silently (observed live, evaluation.md probe 2); the application cannot
        # see that, which is why LOGIN-05 adds a probe. Here: the value is sent as is, and nothing else changes.
        self.hint("renamed-alias")
        self.assertEqual(self.start()["kc_idp_hint"], ["renamed-alias"])
        self.assertEqual(self.start(other="1")["kc_idp_hint"], [""])

    def test_a_value_that_is_not_an_alias_is_dropped_not_sent(self):
        for value in ("git lab", "a/b", 'x"><y'):
            with self.subTest(value=value):
                with patch.dict(os.environ, {"KEYCLOAK_IDP_HINT": value}):
                    with self.assertLogs("services.login_idp_hint", level="WARNING"):
                        params = self.start()
                self.assertNotIn("kc_idp_hint", params)


class ShapeG_KeycloakSideRedirector(_Shape):
    """The realm's Identity Provider Redirector has a default provider; the app's setting is empty."""

    def test_continue_sends_nothing_and_lets_the_redirector_decide(self):
        self.hint("")
        self.assertNotIn("kc_idp_hint", self.start())

    def test_other_and_switch_send_the_empty_hint_that_skips_the_redirector(self):
        # Keycloak's IdentityProviderAuthenticator: a present but empty kc_idp_hint is "attempted", so the browser
        # flow goes on to the realm's own form instead of the default provider (walked on a local 26.5).
        self.hint("gitlab")
        for form in ({"other": "1"}, {"switch": "1"}):
            with self.subTest(form=form):
                params = self.start(**form)
                self.assertIn("kc_idp_hint", params)
                self.assertEqual(params["kc_idp_hint"], [""])
                self.assertNotIn("prompt", params)


class RoleMappingTestCase(unittest.TestCase):
    """utils/role_mapping.py: one rule for the token's `groups` claim and the admin API's group list."""

    def test_leaf_names(self):
        from utils.role_mapping import group_leaf_names
        self.assertEqual(group_leaf_names(["/admin", "admin", "/Dashboard/admin", " /A/B/sec-admin "]),
                         ["admin", "admin", "admin", "sec-admin"])
        self.assertEqual(group_leaf_names("/Product-Owner"), ["product-owner"])
        self.assertEqual(group_leaf_names(None), [])
        self.assertEqual(group_leaf_names(["", "/", 42, None, {"name": "admin"}]), [])
        self.assertEqual(group_leaf_names({"not": "a list"}), [])

    def test_roles_and_precedence(self):
        from utils.role_mapping import role_from_groups
        self.assertEqual(role_from_groups([]), "user")
        self.assertEqual(role_from_groups(None), "user")
        self.assertEqual(role_from_groups(["/developers"]), "user")
        self.assertEqual(role_from_groups(["/Company/IT/admin"]), "admin")
        self.assertEqual(role_from_groups(["/security-admin"]), "sec_admin")
        self.assertEqual(role_from_groups(["/sec-admin"]), "sec_admin")
        self.assertEqual(role_from_groups(["/product-owner"]), "po")
        self.assertEqual(role_from_groups(["/product-owner", "/sec-admin", "/admin"]), "admin")
        self.assertEqual(role_from_groups(["/product-owner", "/sec-admin"]), "sec_admin")
        self.assertEqual(role_from_groups("/ADMIN"), "admin")

    def test_the_groups_the_app_writes_are_the_groups_it_reads(self):
        from services.keycloak_service import PROVISIONABLE_ROLES, ROLE_TO_GROUP, group_for_role
        from utils.role_mapping import role_from_groups
        for role, group in ROLE_TO_GROUP.items():
            self.assertEqual(role_from_groups([f"/{group}"]), role)
        # KC-03: every role an admin can give, the manager's included (its group read from the setting; outside an app
        # context the setting is its default), comes back from the group the app writes for it.
        for role in PROVISIONABLE_ROLES:
            with self.subTest(role=role):
                group = group_for_role(role)
                self.assertEqual(role_from_groups([f"/{group}"] if group else []), role)

    # -- KC-03: the manager role ------------------------------------------------------------------------------------

    def test_the_manager_group_gives_the_manager_role_at_any_depth(self):
        from utils.role_mapping import role_from_groups
        self.assertEqual(role_from_groups(["/manager"]), "manager")
        self.assertEqual(role_from_groups(["/Dashboard/manager"]), "manager")
        self.assertEqual(role_from_groups("/MANAGER"), "manager")

    def test_precedence_is_admin_sec_admin_manager_po_user(self):
        """User decision S4 b: manager beats po; admin and sec_admin beat manager."""
        from utils.role_mapping import ROLE_GROUPS, role_from_groups
        self.assertEqual([role for role, _ in ROLE_GROUPS], ["admin", "sec_admin", "manager", "po"])
        self.assertEqual(role_from_groups(["/manager", "/admin"]), "admin")
        self.assertEqual(role_from_groups(["/manager", "/sec-admin"]), "sec_admin")
        self.assertEqual(role_from_groups(["/product-owner", "/manager"]), "manager")
        self.assertEqual(role_from_groups(["/developers", "/manager"]), "manager")
        self.assertEqual(role_from_groups(["/product-owner", "/manager", "/security-admin", "/admin"]), "admin")

    def test_the_configured_manager_group_replaces_the_default(self):
        from utils.role_mapping import role_from_groups
        self.assertEqual(role_from_groups(["/Company/Leads"], "leads"), "manager")
        self.assertEqual(role_from_groups(["/Company/Leads"], "Leads"), "manager")
        self.assertEqual(role_from_groups(["/manager"], "leads"), "user", "the default name no longer counts")
        self.assertEqual(role_from_groups(["/leads", "/admin"], "leads"), "admin")

    def test_the_setting_reader_falls_back_to_the_default(self):
        from utils.role_mapping import configured_manager_group, valid_manager_group

        class Settings:
            def __init__(self, value):
                self.value = value

            def get(self, key, default=None):
                assert key == "KEYCLOAK_MANAGER_GROUP"
                return default if self.value is None else self.value

        self.assertEqual(configured_manager_group(Settings(None)), "manager")
        self.assertEqual(configured_manager_group(Settings("")), "manager")
        self.assertEqual(configured_manager_group(Settings(" leads ")), "leads")
        with self.assertLogs("utils.role_mapping", level="WARNING"):
            self.assertEqual(configured_manager_group(Settings("product-owner")), "manager")
        with self.assertLogs("utils.role_mapping", level="WARNING"):
            self.assertEqual(configured_manager_group(Settings("a/b")), "manager")
        for bad in ("", "admin", "Sec-Admin", "security-admin", "product-owner", "a b", "/manager", "x" * 256, None):
            with self.subTest(bad=bad):
                self.assertFalse(valid_manager_group(bad))
        self.assertTrue(valid_manager_group("dashboard.managers_2"))

    def test_the_registry_refuses_another_roles_group(self):
        from services import setting_registry as registry
        spec = registry.spec_for("KEYCLOAK_MANAGER_GROUP")
        self.assertEqual((spec.default, spec.edit_role, spec.group), ("manager", registry.ADMIN, registry.SIGN_IN_PAGE))
        self.assertEqual(registry.parse(spec, " leads "), "leads")
        for bad in ("", "admin", "product-owner", "a/b"):
            with self.subTest(bad=bad), self.assertRaises(registry.SettingValueError):
                registry.parse(spec, bad)


class ShapeH_ManagerRole(_Shape):
    """KC-03: the manager group, on any shape. Only the role derivation changes: nothing new is sent to Keycloak, and
    the sign-in and the 15-minute sync give the same role for the same groups."""

    def test_continue_sends_nothing_new(self):
        self.hint("gitlab")
        self.assertEqual(set(self.start()), {"kc_idp_hint"})

    def test_a_member_of_the_manager_group_signs_in_as_manager_and_lands_on_projects(self):
        from models import User, db
        location = self.callback(_token("lead@example.com", groups=["/Dashboard/manager", "/product-owner"]))
        self.assertEqual(db.session.get(User, "keycloak-lead@example.com").role, "manager")
        self.assertEqual(urlsplit(location).path, "/", "a manager lands on Projects, not on My Security")

    def test_the_configured_group_name_is_read_at_sign_in(self):
        from models import User, db
        from services.settings_service import SettingsService
        SettingsService().set("KEYCLOAK_MANAGER_GROUP", "leads")
        self.callback(_token("lead@example.com", groups=["/Company/leads"]))
        self.assertEqual(db.session.get(User, "keycloak-lead@example.com").role, "manager")
        self.callback(_token("old@example.com", groups=["/manager"]))
        self.assertEqual(db.session.get(User, "keycloak-old@example.com").role, "user")

    def _sync(self, groups_by_id):
        from models import db
        from services.keycloak_service import KeycloakService
        kc = KeycloakService(MagicMock())
        kc.get_all_users = MagicMock(return_value=[
            {"id": kc_id, "email": f"{kc_id}@example.com", "firstName": kc_id} for kc_id in groups_by_id])
        kc.get_user_groups = MagicMock(side_effect=lambda kc_id: groups_by_id[kc_id])
        kc.missing_role_groups = MagicMock(return_value=[])   # no realm to ask in this test
        kc.sync_local_users(db.session)

    def _role_rows(self):
        from models import db
        from models.dashboard import AuditLog
        return db.session.query(AuditLog).filter_by(action="role_change").order_by(AuditLog.id).all()

    def test_the_sync_gives_the_role_a_sign_in_gives(self):
        from models import User, db
        from services.settings_service import SettingsService
        SettingsService().set("KEYCLOAK_MANAGER_GROUP", "leads")
        groups = [{"name": "leads", "path": "/Company/leads"}, {"name": "product-owner", "path": "/product-owner"}]
        self._sync({"kc-lead": groups})
        self.assertEqual(db.session.get(User, "kc-lead").role, "manager")
        self.callback(_token("signin@example.com", groups=[g["path"] for g in groups]))
        self.assertEqual(db.session.get(User, "keycloak-signin@example.com").role, "manager")

    def test_a_role_the_sync_changes_is_audited_as_the_sync_job(self):
        from models import User, db
        u = User(id="kc-lead", name="Lead", email="kc-lead@example.com")
        u.role = "po"
        db.session.add(u)
        db.session.commit()
        self._sync({"kc-lead": [{"name": "manager", "path": "/manager"}]})
        self.assertEqual(db.session.get(User, "kc-lead").role, "manager")
        rows = self._role_rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.target_type, row.target_id, row.actor_type, row.user_name),
                         ("user", "kc-lead", "system", "keycloak_sync_job"))
        self.assertIn("from 'po' to 'manager' (Keycloak sync)", row.detail)
        # The same groups again: no change, no row.
        self._sync({"kc-lead": [{"name": "manager", "path": "/manager"}]})
        self.assertEqual(len(self._role_rows()), 1)

    def test_a_role_the_sign_in_changes_is_audited_and_an_unchanged_one_and_a_first_sign_in_are_not(self):
        from models import User, db
        self.callback(_token("lead@example.com", groups=["/product-owner"]))
        self.assertEqual(self._role_rows(), [], "a first sign-in has no earlier role to change")
        self.callback(_token("lead@example.com", groups=["/product-owner"]))
        self.assertEqual(self._role_rows(), [], "the same role writes nothing")
        self.callback(_token("lead@example.com", groups=["/manager"]))
        user = db.session.get(User, "keycloak-lead@example.com")
        self.assertEqual(user.role, "manager")
        (row,) = self._role_rows()
        self.assertEqual((row.target_type, row.target_id, row.actor_type, row.user_name),
                         ("user", user.id, "system", "keycloak_sign_in"))
        self.assertIn("from 'po' to 'manager' (Keycloak sign-in)", row.detail)
        self.callback(_token("lead@example.com", groups=["/manager"]))
        self.assertEqual(len(self._role_rows()), 1, "the same groups again: no new row")

    def test_a_deactivated_manager_stays_deactivated_and_a_new_account_writes_no_role_row(self):
        from models import User, db
        u = User(id="kc-gone", name="Gone", email="kc-gone@example.com")
        u.role = "deactivated"
        db.session.add(u)
        db.session.commit()
        self._sync({"kc-gone": [{"name": "manager", "path": "/manager"}],
                    "kc-new": [{"name": "manager", "path": "/manager"}]})
        self.assertEqual(db.session.get(User, "kc-gone").role, "deactivated")
        self.assertEqual(db.session.get(User, "kc-new").role, "manager")
        self.assertEqual(self._role_rows(), [])


class RealAuthlibShapeTestCase(unittest.TestCase):
    """authlib's own URL building: an empty `kc_idp_hint` is kept on the authorization URL (an absent one is not)."""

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
        from authlib.integrations.flask_client import OAuth
        self.real = OAuth(self.app)
        self.real.register(
            name="keycloak", client_id="test-client", client_secret="test-secret",
            issuer="https://sign-in.example/realms/app",
            authorization_endpoint=AUTHORIZE,
            token_endpoint="https://sign-in.example/realms/app/protocol/openid-connect/token",
            end_session_endpoint=END_SESSION,
            client_kwargs={"scope": "openid profile email"},
        )
        self.patcher = patch("routes.auth.oauth", self.real)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        from models import db
        db.session.remove()
        self.ctx.pop()

    def test_the_three_buttons_on_the_wire(self):
        from services.settings_service import SettingsService
        SettingsService().set("KEYCLOAK_IDP_HINT", "gitlab")
        expected = {"": ["gitlab"], "other": [""], "switch": [""]}
        for button, hint in expected.items():
            with self.subTest(button=button or "continue"):
                data = {button: "1"} if button else {}
                res = self.client.post("/auth/login", data=data)
                self.assertEqual(res.status_code, 302)
                location = urlsplit(res.headers["Location"])
                self.assertEqual(f"{location.scheme}://{location.netloc}{location.path}", AUTHORIZE)
                params = parse_qs(location.query, keep_blank_values=True)
                self.assertEqual(params["kc_idp_hint"], hint)
                self.assertEqual(params["redirect_uri"], ["http://localhost/auth/callback"])
                self.assertEqual(params["response_type"], ["code"])
                self.assertNotIn("prompt", params)
                self.assertNotIn("login_hint", params)
        SettingsService().set("KEYCLOAK_IDP_HINT", "")
        res = self.client.post("/auth/login", data={})
        self.assertNotIn("kc_idp_hint", parse_qs(urlsplit(res.headers["Location"]).query, keep_blank_values=True))


if __name__ == "__main__":
    unittest.main()
