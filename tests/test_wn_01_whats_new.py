"""WN-01: the what's-new window after a release.

Selection (pure functions): never-dismissed users count as having dismissed BASELINE (0.7.1), the release before the
first one with entries; after a dismissal, every newer
release up to the running one; an unreleased version never; entries for other roles never; versions compare as
versions (0.10.0 > 0.9.0); at most three releases in the window.

The window (requests): a page only ever gets an empty placeholder with a fixed URL, never entry text or links (option
b, 2026-09-28); the first full-page GET of a session gets it and the second does not; the fragment at
/whats-new/window is the signed-in user's own pending entries, 204 when there are none, never cached, and writes
nothing; "don't show again" records the running release on the user's own row; a new release shows only its own
entries; POSTs, redirects, JSON, fragments and error pages never get the placeholder and do not use up the session;
the dismiss endpoint needs a login and a CSRF token; logout clears "Close"; the migration can run twice; text follows
the language.
"""
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

PLACEHOLDER = '<div hidden data-whats-new-src="/whats-new/window"></div>'
WINDOW = 'id="whatsNewModal"'  # the window itself, only ever in the fragment


def E(version, title="t", roles=(), enabled_by=None):
    from services.whats_new import Entry
    return Entry(version, title, "b", icon="sparkles", roles=roles, enabled_by=enabled_by)


def guide_pages_missing(doc):
    """The source files of a `doc` field (a guide page, DOCS-INFRA-03) that do not exist, in both languages."""
    if doc is None:
        return []
    from services.userdocs_links import split_target
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        path, _ = split_target(doc)
    except ValueError:
        return [f"{doc}: not a page path"]
    return [f"userdocs/content/{lang}/{path}.md" for lang in ("en", "tr")
            if not os.path.isfile(os.path.join(root, "userdocs", "content", lang, f"{path}.md"))]


class _Switches:
    """A settings service with fixed on/off answers (`get_bool` is all the selection asks)."""

    def __init__(self, **on):
        self.on = on

    def get_bool(self, key, default):
        return self.on.get(key, default)


class SelectionTestCase(unittest.TestCase):

    def _versions(self, result):
        return [v for v, _ in result]

    def test_never_dismissed_counts_as_the_baseline(self):
        from services.whats_new import pending, BASELINE
        self.assertEqual(BASELINE, "0.7.1")
        entries = (E("0.7.4"), E("0.7.3"), E("0.7.2"), E("0.7.1"))
        # Everything after the baseline up to the running release; not the baseline itself, not unreleased ones.
        self.assertEqual(self._versions(pending("user", None, "0.7.3", entries)), ["0.7.3", "0.7.2"])
        self.assertEqual(self._versions(pending("user", None, "0.7.2", entries)), ["0.7.2"])
        self.assertEqual(pending("user", None, "0.7.1", entries), [])

    def test_after_a_dismissal_newer_releases_up_to_the_running_one(self):
        from services.whats_new import pending
        entries = (E("0.8.0"), E("0.7.4"), E("0.7.3"), E("0.7.2"))
        self.assertEqual(self._versions(pending("user", "0.7.2", "0.7.4", entries)), ["0.7.4", "0.7.3"])
        self.assertEqual(pending("user", "0.7.4", "0.7.4", entries), [])
        # The running release has no entries of its own: the undismissed older one still shows.
        self.assertEqual(self._versions(pending("user", "0.7.2", "0.7.5", (E("0.7.3"),))), ["0.7.3"])

    def test_versions_compare_as_versions(self):
        from services.whats_new import pending
        entries = (E("0.10.0"), E("0.9.0"))
        self.assertEqual(self._versions(pending("user", "0.9.0", "0.10.0", entries)), ["0.10.0"])
        self.assertEqual(self._versions(pending("user", "0.2.0", "0.10.0", entries)), ["0.10.0", "0.9.0"])

    def test_role_filter(self):
        from services.whats_new import pending, released
        entries = (E("0.7.2", "admins", roles=("admin", "sec_admin")), E("0.7.2", "everyone"))
        titles = lambda r: [e.title for _, es in r for e in es]
        self.assertEqual(titles(pending("user", None, "0.7.2", entries)), ["everyone"])
        self.assertEqual(titles(pending("sec_admin", None, "0.7.2", entries)), ["admins", "everyone"])
        self.assertEqual(titles(released("user", "0.7.2", entries)), ["everyone"])

    def test_at_most_three_releases_and_the_rest_is_said(self):
        from services.whats_new import pending, more_than_shown
        entries = tuple(E(f"0.7.{n}") for n in range(2, 8))
        self.assertEqual(self._versions(pending("user", "0.7.1", "0.7.7", entries)), ["0.7.7", "0.7.6", "0.7.5"])
        self.assertTrue(more_than_shown("user", "0.7.1", "0.7.7", entries))
        self.assertFalse(more_than_shown("user", "0.7.4", "0.7.7", entries))

    def test_an_entry_behind_a_switch_shows_only_while_the_switch_is_on(self):
        from services.whats_new import more_than_shown, pending, released
        entries = (E("0.7.3", "gated", enabled_by="WN_TEST_SWITCH"), E("0.7.2", "plain"))
        titles = lambda groups: [e.title for _v, es in groups for e in es]
        for on, expected in ((False, ["plain"]), (True, ["gated", "plain"])):
            with self.subTest(switch=on):
                settings = _Switches(WN_TEST_SWITCH=on)
                self.assertEqual(titles(pending("user", None, "0.7.3", entries, settings)), expected)
                self.assertEqual(titles(released("user", "0.7.3", entries, settings)), expected)
        # A version whose only entry is switched off is not a version of the window at all.
        only = (E("0.7.3", "gated", enabled_by="WN_TEST_SWITCH"),)
        self.assertEqual(pending("user", None, "0.7.3", only, _Switches()), [])
        self.assertFalse(more_than_shown("user", "0.7.1", "0.7.9", only, _Switches()))
        many = tuple(E(f"0.7.{i}", enabled_by="WN_TEST_SWITCH") for i in range(2, 9))
        self.assertFalse(more_than_shown("user", "0.7.1", "0.7.8", many, _Switches()))
        self.assertTrue(more_than_shown("user", "0.7.1", "0.7.8", many, _Switches(WN_TEST_SWITCH=True)))

    def test_a_switched_entry_is_off_without_an_app_or_a_settings_service(self):
        from services.whats_new import pending
        self.assertEqual(pending("user", None, "0.7.3", (E("0.7.3", enabled_by="WN_TEST_SWITCH"),)), [])

    def test_the_cpe_product_history_entry_follows_the_switch(self):
        # CPE_CHECK_ENABLED was off in 0.8.8, so the entry did not ship then; the switch is on in production since
        # 2026-10-09 and the entry ships with 0.8.15 (CPE-02-F4-F2), still gated by the switch.
        from services.whats_new import ENTRIES
        self.assertEqual([e for e in ENTRIES if e.version == "0.8.8" and e.icon == "history"], [])
        history = [e for e in ENTRIES if "Product history" in str(e.body)]
        self.assertEqual([e.version for e in history], ["0.8.15"])
        for e in history:
            self.assertEqual(e.enabled_by, "CPE_CHECK_ENABLED")

    def test_released_page_hides_unreleased(self):
        from services.whats_new import released
        self.assertEqual(self._versions(released("user", "0.7.2", (E("0.7.3"), E("0.7.2")))), ["0.7.2"])


class WindowTestCase(unittest.TestCase):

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
        db.create_all()  # this module must not depend on another worker's migrations
        self.users = {}
        for uid, role, locale in (("wn-admin", "admin", "en"), ("wn-user", "user", "en"), ("wn-tr", "user", "tr")):
            u = User(id=uid, name=uid, email=f"{uid}@test.com")
            u.role, u.locale = role, locale
            db.session.add(u)
            self.users[uid] = u
        db.session.commit()
        self.version = mock.patch("routes.whats_new.get_app_version", side_effect=lambda: self.VERSION)
        self.version.start()
        self.client = self.app.test_client()

    def tearDown(self):
        self.version.stop()
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, uid, client=None):
        from flask_babel import refresh
        refresh()
        with (client or self.client).session_transaction() as sess:
            sess["_user_id"] = uid
            sess["_fresh"] = True

    def _get(self, path="/standards/owasp", client=None, **kw):
        from flask_babel import refresh
        refresh()
        return (client or self.client).get(path, **kw)

    def _user(self, uid):
        from models import User
        self.db.session.expire_all()
        return self.db.session.get(User, uid)

    def _window(self, client=None, **kw):
        from flask_babel import refresh
        refresh()
        return (client or self.client).get("/whats-new/window", **kw)

    def test_a_page_gets_only_the_placeholder_once_per_session(self):
        self._login("wn-user")
        first = self._get()
        self.assertEqual(first.status_code, 200)
        html = first.data.decode()
        self.assertEqual(html.count(PLACEHOLDER), 1)
        self.assertLess(html.index(PLACEHOLDER), html.rindex("</body>"))
        # No entry text, no window, no link from the window in the page's own HTML.
        self.assertNotIn(WINDOW, html)
        self.assertNotIn("We speak Turkish now", html)
        self.assertNotIn("Go to page", html)
        self.assertNotIn(PLACEHOLDER, self._get().data.decode())

    def test_the_fragment_is_the_users_own_window(self):
        self._login("wn-user")
        resp = self._window()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers["Cache-Control"], "no-store")
        html = resp.data.decode()
        self.assertIn(WINDOW, html)
        self.assertIn('data-whats-new-version="0.7.2"', html)
        self.assertIn("We speak Turkish now", html)
        self.assertNotIn("data-app-shell", html)
        self.assertNotIn("<script", html)  # the buttons are wired by initWhatsNew
        # No parameter can point it at another user or another version.
        u = self._user("wn-user")
        u.whats_new_dismissed_version = "0.7.2"
        self.db.session.commit()
        self.assertEqual(self._window(query_string={"user": "wn-admin", "version": "0.7.1"}).status_code, 204)

    def test_the_fragment_needs_a_login_and_writes_nothing(self):
        self.assertIn(self.app.test_client().get("/whats-new/window").status_code, (302, 401))
        self._login("wn-user")
        self.assertEqual(self._window().status_code, 200)
        with self.client.session_transaction() as sess:
            self.assertNotIn("whats_new_shown_for", sess)
        self.assertIsNone(self._user("wn-user").whats_new_dismissed_version)
        # The page still places the placeholder: the fragment did not use up the session.
        self.assertIn(PLACEHOLDER, self._get().data.decode())

    def test_dont_show_again_records_the_release_and_a_new_session_is_quiet(self):
        self._login("wn-user")
        self.assertIn(PLACEHOLDER, self._get().data.decode())
        resp = self.client.post("/whats-new/dismiss")
        self.assertEqual((resp.status_code, resp.get_json()), (200, {"dismissed_version": "0.7.2"}))
        self.assertEqual(self._user("wn-user").whats_new_dismissed_version, "0.7.2")
        self.assertIsNone(self._user("wn-admin").whats_new_dismissed_version)  # only the caller's row
        fresh = self.app.test_client()
        self._login("wn-user", fresh)
        self.assertNotIn(PLACEHOLDER, self._get(client=fresh).data.decode())
        self.assertEqual(self._window(client=fresh).status_code, 204)

    def test_a_new_release_shows_again_with_only_its_entries(self):
        from services import whats_new
        entries = whats_new.ENTRIES + (E("0.7.3", "Brand new in 0.7.3"),)
        u = self._user("wn-user")
        u.whats_new_dismissed_version = "0.7.2"
        self.db.session.commit()
        self._login("wn-user")
        self.assertNotIn(PLACEHOLDER, self._get().data.decode())
        self.VERSION = "0.7.3"
        with mock.patch.object(whats_new, "ENTRIES", entries):
            self.assertIn(PLACEHOLDER, self._get().data.decode())
            html = self._window().data.decode()
        self.assertIn("Brand new in 0.7.3", html)
        self.assertIn('data-whats-new-version="0.7.3"', html)
        self.assertNotIn('data-whats-new-version="0.7.2"', html)

    def test_admin_entry_is_not_shown_to_a_user(self):
        from services import whats_new
        entries = whats_new.ENTRIES + (E("0.7.2", "Only for admins", roles=("admin",)),)
        with mock.patch.object(whats_new, "ENTRIES", entries):
            self._login("wn-user")
            self.assertNotIn("Only for admins", self._window().data.decode())
            fresh = self.app.test_client()
            self._login("wn-admin", fresh)
            self.assertIn("Only for admins", self._window(client=fresh).data.decode())

    def test_posts_redirects_json_and_fragments_never_get_it_or_use_it_up(self):
        self._login("wn-user")
        post = self.client.post("/preferences/locale", data={"locale": "en", "next": "/standards/owasp"})
        self.assertEqual(post.status_code, 302)
        self.assertNotIn(PLACEHOLDER, post.data.decode())
        self.assertNotIn(PLACEHOLDER, self._get(headers={"HX-Request": "true"}).data.decode())
        self.assertNotIn(PLACEHOLDER, self._get(headers={"X-Requested-With": "XMLHttpRequest"}).data.decode())
        self.assertNotIn(PLACEHOLDER, self._get("/whats-new").data.decode())
        self.assertNotIn(PLACEHOLDER, self._window().data.decode())
        # None of the above used up the session: the next full page still gets the placeholder.
        self.assertIn(PLACEHOLDER, self._get().data.decode())

    def test_error_status_pages_do_not_get_it(self):
        self._login("wn-user")
        resp = self._get("/findings?cwe=abc")
        self.assertEqual(resp.status_code, 400)
        self.assertNotIn(PLACEHOLDER, resp.data.decode())
        self.assertIn(PLACEHOLDER, self._get().data.decode())

    def test_dismiss_needs_a_login_and_a_csrf_token(self):
        anon = self.app.test_client()
        self.assertIn(anon.post("/whats-new/dismiss").status_code, (302, 401))
        self.app.config["WTF_CSRF_ENABLED"] = True
        try:
            self._login("wn-user")
            self.assertEqual(self.client.post("/whats-new/dismiss").status_code, 400)
        finally:
            self.app.config["WTF_CSRF_ENABLED"] = False
        self.assertIsNone(self._user("wn-user").whats_new_dismissed_version)

    def test_logout_clears_close(self):
        self._login("wn-user")
        self.assertIn(PLACEHOLDER, self._get().data.decode())
        self.assertNotIn(PLACEHOLDER, self._get().data.decode())
        self.assertEqual(self.client.post("/auth/logout").status_code, 302)
        self._login("wn-user")
        self.assertIn(PLACEHOLDER, self._get().data.decode())

    def _versions_for(self, dismissed):
        """Window versions for wn-user with the real entries while the running release is 0.7.3."""
        u = self._user("wn-user")
        u.whats_new_dismissed_version = dismissed
        self.db.session.commit()
        self.VERSION = "0.7.3"
        fresh = self.app.test_client()
        self._login("wn-user", fresh)
        resp = self._window(client=fresh)
        return resp.status_code, re.findall(r'data-whats-new-version="([^"]+)"', resp.data.decode())

    def test_first_release_with_the_window_shows_0_7_2_and_0_7_3_to_everyone(self):
        status, versions = self._versions_for(None)
        self.assertEqual((status, versions), (200, ["0.7.3", "0.7.2"]))

    def test_dismissed_0_7_2_sees_only_0_7_3(self):
        self.assertEqual(self._versions_for("0.7.2"), (200, ["0.7.3"]))

    def test_dismissed_0_7_3_sees_nothing(self):
        self.assertEqual(self._versions_for("0.7.3"), (204, []))

    def test_all_whats_new_page(self):
        self._login("wn-user")
        html = self._get("/whats-new").data.decode()
        self.assertIn('data-whats-new-version="0.7.2"', html)
        self.assertIn('href="/whats-new"', html)  # the user-menu link

    def test_entries_use_real_icons_and_endpoints(self):
        from flask import url_for
        from services.whats_new import ENTRIES, HIGHLIGHTS
        sprite = open(os.path.join(self.app.root_path, "static/icons/lucide.svg")).read()
        with self.app.test_request_context():
            for e in ENTRIES + HIGHLIGHTS:
                with self.subTest(title=str(e.title)):
                    self.assertIn(f'id="{e.icon}"', sprite)
                    if e.link_endpoint:
                        url_for(e.link_endpoint)
                    self.assertEqual(guide_pages_missing(e.doc), [])
        keys = [h.key for h in HIGHLIGHTS]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertTrue(10 <= len(HIGHLIGHTS) <= 15, len(HIGHLIGHTS))

    def test_a_doc_that_names_no_page_fails(self):
        """DOCS-INFRA-03: `doc` is a guide page of both languages; a path with no source file is caught."""
        self.assertEqual(guide_pages_missing(None), [])
        self.assertEqual(guide_pages_missing("index"), [])
        self.assertEqual(guide_pages_missing("index#welcome"), [])
        self.assertEqual(guide_pages_missing("no/such/page"),
                         ["userdocs/content/en/no/such/page.md", "userdocs/content/tr/no/such/page.md"])
        self.assertTrue(guide_pages_missing("../etc/passwd"))

    # --- WN-05: highlights ---------------------------------------------------------------------------------

    def test_highlights_follow_the_role(self):
        from services.whats_new import highlights_for
        keys = lambda role: {h.key for h in highlights_for(role)}
        self.assertNotIn("triage", keys("user"))
        self.assertNotIn("weekly-pdf", keys("user"))
        self.assertIn("triage", keys("po"))
        self.assertNotIn("weekly-pdf", keys("sec_admin"))
        self.assertIn("weekly-pdf", keys("admin"))
        self._login("wn-user")
        html = self._get("/whats-new").data.decode()
        self.assertIn("data-you-might-have-missed", html)
        self.assertIn('data-highlight="search"', html)
        self.assertNotIn('data-highlight="triage"', html)

    def test_card_is_only_in_the_fragment(self):
        self._login("wn-user")
        page = self._get().data.decode()
        self.assertIn(PLACEHOLDER, page)
        self.assertNotIn("data-did-you-know", page)
        self.assertNotIn("data-highlight", page)
        fragment = self._window().data.decode()
        self.assertEqual(fragment.count("data-did-you-know"), 1)
        self.assertEqual(fragment.count("data-highlight="), 1)

    def test_card_is_stable_in_a_release_and_moves_on_in_the_next(self):
        from services.whats_new import card_for
        for uid in ("wn-user", "wn-admin", "someone-else"):
            with self.subTest(uid=uid):
                a = card_for(uid, "user", "0.7.3")
                self.assertEqual(card_for(uid, "user", "0.7.3").key, a.key)
                self.assertNotEqual(card_for(uid, "user", "0.7.4").key, a.key)
        # The fragment shows the same card on every load within a release.
        self._login("wn-user")
        first = re.findall(r'data-highlight="([^"]+)"', self._window().data.decode())
        again = re.findall(r'data-highlight="([^"]+)"', self._window().data.decode())
        self.assertEqual(first, again)

    def test_a_role_with_no_highlights_gets_no_card(self):
        from services import whats_new
        only_admin = (whats_new.Highlight("x", "Admins only", "b", icon="sparkles", roles=("admin",)),)
        self.assertIsNone(whats_new.card_for("wn-user", "user", "0.7.2", only_admin))
        with mock.patch.object(whats_new, "HIGHLIGHTS", only_admin):
            self._login("wn-user")
            fragment = self._window()
            self.assertEqual(fragment.status_code, 200)  # the release entries still show
            self.assertNotIn("data-did-you-know", fragment.data.decode())

    def test_a_switched_off_feature_is_neither_listed_nor_picked(self):
        from services import whats_new
        settings = self.app.config["SETTINGS_SERVICE"]
        gated = (whats_new.Highlight("always", "t", "b", icon="sparkles"),
                 whats_new.Highlight("gated", "t", "b", icon="sparkles", enabled_by="WN_TEST_SWITCH"))
        picks = lambda: {whats_new.card_for(uid, "user", v, gated).key
                         for uid in ("wn-user", "wn-admin", "a", "b", "c", "d") for v in ("0.7.2", "0.7.3", "0.7.4")}
        for off in (None, "false"):  # unset, then explicitly off
            with self.subTest(switch=off):
                if off:
                    settings.set("WN_TEST_SWITCH", off)
                self.assertEqual([h.key for h in whats_new.highlights_for("user", gated)], ["always"])
                self.assertEqual(picks(), {"always"})  # the pick lands on a visible highlight, every time
        settings.set("WN_TEST_SWITCH", "true")
        self.assertEqual([h.key for h in whats_new.highlights_for("user", gated)], ["always", "gated"])
        self.assertEqual(picks(), {"always", "gated"})

        # The real switches: the list page and the window card follow them.
        self._login("wn-admin")
        for value in ("false", "true"):
            with self.subTest(value=value):
                settings.set("MANUAL_SCAN_ENABLED", value)
                settings.set("AI_REVIEW_ENABLED", value)
                keys = {h.key for h in whats_new.highlights_for("admin")}
                page = self._get("/whats-new").data.decode()
                for key in ("manual-scan", "ai-review"):
                    self.assertEqual(key in keys, value == "true")
                    self.assertEqual(f'data-highlight="{key}"' in page, value == "true")
        settings.set("MANUAL_SCAN_ENABLED", "false")
        only_scan = tuple(h for h in whats_new.HIGHLIGHTS if h.key == "manual-scan")
        with mock.patch.object(whats_new, "HIGHLIGHTS", only_scan):
            fragment = self._window()
            self.assertEqual(fragment.status_code, 200)  # the release entries still show
            self.assertNotIn("data-did-you-know", fragment.data.decode())

    def test_migration_160_runs_twice(self):
        from services.migration_service import _migrate_160_add_user_whats_new_dismissed_version as m160
        m160(self.app)
        m160(self.app)
        self.assertIsNone(self._user("wn-user").whats_new_dismissed_version)

    def test_text_follows_the_language(self):
        self._login("wn-tr")
        tr = self._window().data.decode()
        self.assertIn("Artık Türkçe konuşuyoruz", tr)
        self.assertIn("Bir daha gösterme", tr)
        fresh = self.app.test_client()
        self._login("wn-user", fresh)
        self.assertIn("We speak Turkish now", self._window(client=fresh).data.decode())


if __name__ == "__main__":
    unittest.main()
