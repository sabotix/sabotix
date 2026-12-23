"""WN-06: contextual hints, now and then, on the page the user is on, and fully switchable.

Content: every hint names a real page, kind, sprite icon and (optional) link; keys are unique.
When a hint is due: never with the admin's or the user's switch off; at most once per frequency window (24 hours,
7 days, once per session); only the kinds the user keeps; a seen hint does not come back, a reset brings seen ones
back but not the ones hidden for good; roles and feature switches (`enabled_by`) apply.
The page: only an empty placeholder with a fixed URL and the endpoint, and only when a hint is due; never together
with the what's-new window, nor within a day of it. The card is a POST that records the hint; 204 when nothing is due.
Preferences: GET /preferences/ shows every switch; saving validates and redirects only to local paths.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

HINT_SRC = 'data-hint-src="/hints/next"'


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class HintsTestCase(unittest.TestCase):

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
        for uid, role in (("h-user", "user"), ("h-admin", "admin")):
            u = User(id=uid, name=uid, email=f"{uid}@test.com")
            u.role, u.locale = role, "en"
            # Nothing pending in what's new, so it does not take the page (WN-01).
            u.whats_new_dismissed_version = "99.0.0"
            db.session.add(u)
        db.session.commit()
        self.settings = self.app.config["SETTINGS_SERVICE"]
        self.client = self.app.test_client()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # --- helpers -----------------------------------------------------------------------------------------------

    def _fresh(self):
        from flask_babel import refresh
        refresh()

    def _login(self, uid, client=None):
        self._fresh()
        with (client or self.client).session_transaction() as sess:
            sess["_user_id"] = uid
            sess["_fresh"] = True

    def _get(self, path, client=None, **kw):
        self._fresh()
        return (client or self.client).get(path, **kw)

    def _next(self, page="dashboard.all_findings", client=None):
        self._fresh()
        return (client or self.client).post("/hints/next", data={"page": page})

    def _user(self, uid):
        from models import User
        self.db.session.expire_all()
        return self.db.session.get(User, uid)

    def _set_user(self, uid, **fields):
        user = self._user(uid)
        for name, value in fields.items():
            setattr(user, name, value)
        self.db.session.commit()

    def _shown_key(self, response):
        match = re.search(r'data-hint="([^"]+)"', response.data.decode())
        return match.group(1) if match else None

    # --- content -----------------------------------------------------------------------------------------------

    def test_every_hint_names_a_real_page_kind_icon_and_link(self):
        from services import hints
        endpoints = {rule.endpoint for rule in self.app.url_map.iter_rules()}
        sprite = open(os.path.join(self.app.root_path, "static/icons/lucide.svg")).read()
        self.assertEqual(len({h.key for h in hints.HINTS}), len(hints.HINTS))
        self.assertEqual(len(hints.HINTS), 17)
        self.assertEqual(len(hints.HINT_ENDPOINTS), 9)
        for h in hints.HINTS:
            with self.subTest(hint=h.key):
                self.assertIn(h.endpoint, endpoints)
                self.assertIn(h.kind, hints.KINDS)
                self.assertIn(f'id="{h.icon}"', sprite)
                self.assertLessEqual(len(h.key), 64)
                if h.link_endpoint:
                    self.assertIn(h.link_endpoint, endpoints)
                for role in h.roles:
                    self.assertIn(role, ("admin", "sec_admin", "po", "user"))

    # --- the placeholder and the card --------------------------------------------------------------------------

    def test_a_due_hint_gets_a_placeholder_and_the_card_records_it(self):
        self._login("h-user")
        page = self._get("/findings").data.decode()
        self.assertIn(HINT_SRC, page)
        self.assertIn('data-hint-page="dashboard.all_findings"', page)
        self.assertNotIn("data-hint=", page)  # no hint text in the page itself
        card = self._next()
        self.assertEqual(card.status_code, 200)
        self.assertEqual(card.headers["Cache-Control"], "no-store")
        self.assertEqual(self._shown_key(card), "findings-presets")
        self.assertIsNotNone(self._user("h-user").hints_last_shown_at)
        # Not due any more: no placeholder, and the card answers 204.
        self.assertNotIn(HINT_SRC, self._get("/findings").data.decode())
        self.assertEqual(self._next().status_code, 204)

    def test_a_seen_hint_does_not_come_back(self):
        self._login("h-user")
        self.assertEqual(self._shown_key(self._next()), "findings-presets")
        self._set_user("h-user", hints_last_shown_at=utcnow() - timedelta(hours=25))
        self.assertEqual(self._shown_key(self._next()), "findings-not-listed")
        self._set_user("h-user", hints_last_shown_at=utcnow() - timedelta(hours=25))
        self.assertEqual(self._next().status_code, 204)  # both seen

    def test_pages_without_hints_and_non_page_requests_get_no_placeholder(self):
        self._login("h-user")
        self.assertNotIn(HINT_SRC, self._get("/whats-new").data.decode())
        self.assertNotIn(HINT_SRC, self._get("/findings", headers={"HX-Request": "true"}).data.decode())
        self.assertEqual(self._next(page="dashboard.index").status_code, 204)
        self.assertEqual(self._next(page="nope").status_code, 204)

    def test_the_card_needs_a_login(self):
        self._fresh()
        self.assertIn(self.client.post("/hints/next", data={"page": "dashboard.all_findings"}).status_code,
                      (302, 401))

    # --- switches ----------------------------------------------------------------------------------------------

    def test_the_admin_switch_wins(self):
        self.settings.set("HINTS_ENABLED", "0")
        self._login("h-user")
        self.assertNotIn(HINT_SRC, self._get("/findings").data.decode())
        self.assertEqual(self._next().status_code, 204)
        self.settings.set("HINTS_ENABLED", "1")
        self.assertIn(HINT_SRC, self._get("/findings").data.decode())

    def test_the_user_switch_and_turn_off_from_the_card(self):
        self._login("h-user")
        self.assertEqual(self.client.post("/hints/off").status_code, 200)
        self.assertIs(self._user("h-user").hints_enabled, False)
        self.assertNotIn(HINT_SRC, self._get("/findings").data.decode())
        self.assertEqual(self._next().status_code, 204)

    def test_frequency_windows(self):
        from services import hints
        user = self._user("h-user")
        now = utcnow()
        for frequency, not_yet, due in (("daily", timedelta(hours=23), timedelta(hours=24)),
                                        ("weekly", timedelta(days=6, hours=23), timedelta(days=7))):
            with self.subTest(frequency=frequency):
                user.hints_frequency = frequency
                user.hints_last_shown_at = now - not_yet
                self.assertFalse(hints.is_due(user, {}, now))
                user.hints_last_shown_at = now - due
                self.assertTrue(hints.is_due(user, {}, now))
        user.hints_frequency = "session"
        user.hints_last_shown_at = now
        self.assertTrue(hints.is_due(user, {}, now))
        self.assertFalse(hints.is_due(user, {hints.SESSION_FLAG: True}, now))

    def test_the_admin_default_frequency_applies_until_the_user_chooses(self):
        from services import hints
        user = self._user("h-user")
        user.hints_last_shown_at = utcnow() - timedelta(days=2)
        self.settings.set("HINTS_DEFAULT_FREQUENCY", "weekly")
        self.assertEqual(hints.preferences(user).frequency, "weekly")
        self.assertFalse(hints.is_due(user, {}))
        user.hints_frequency = "daily"
        self.assertTrue(hints.is_due(user, {}))

    def test_kinds_filter(self):
        self._set_user("h-user", hints_kinds="edge_case")
        self._login("h-user")
        self.assertEqual(self._shown_key(self._next()), "findings-not-listed")
        self._set_user("h-user", hints_kinds="")
        self.assertNotIn(HINT_SRC, self._get("/findings").data.decode())

    def test_never_again_survives_a_reset_and_seen_ones_come_back(self):
        from services import hints
        self._login("h-user")
        self.assertEqual(self.client.post("/hints/findings-presets/dismiss").status_code, 200)
        self.assertEqual(self._shown_key(self._next()), "findings-not-listed")
        self.assertEqual(hints.counts(self._user("h-user")), (1, 1))
        self.assertEqual(self.client.post("/preferences/hints/reset").status_code, 302)
        self.assertEqual(hints.counts(self._user("h-user")), (0, 1))
        self.assertIsNone(self._user("h-user").hints_last_shown_at)
        self.assertEqual(self._shown_key(self._next()), "findings-not-listed")
        self.assertEqual(self.client.post("/hints/no-such-hint/dismiss").status_code, 404)

    def test_roles_and_feature_switches(self):
        from services import hints
        page = "projects.finding_details"
        self.settings.set("AI_REVIEW_ENABLED", "true")
        self.assertIn("ai-assessment", [h.key for h in hints.hints_for_page(page, "admin")])
        self.assertNotIn("ai-assessment", [h.key for h in hints.hints_for_page(page, "user")])
        self.settings.set("AI_REVIEW_ENABLED", "false")
        self.assertNotIn("ai-assessment", [h.key for h in hints.hints_for_page(page, "admin")])
        scans = "manual_scans.run_scan_form"
        self.settings.set("MANUAL_SCAN_ENABLED", "false")
        self.assertEqual(hints.hints_for_page(scans, "admin"), [])
        self.settings.set("MANUAL_SCAN_ENABLED", "true")
        self.assertEqual(len(hints.hints_for_page(scans, "admin")), 3)

    def test_the_admin_settings_are_read_once_per_request(self):
        from services import hints
        user = self._user("h-user")
        with self.app.test_request_context("/findings"):
            with mock.patch.object(self.settings, "get", wraps=self.settings.get) as get:
                for _ in range(3):
                    hints.is_due(user, {})
                    hints.preferences(user)
                    hints.instance_enabled()
            keys = [c.args[0] for c in get.call_args_list]
        self.assertEqual(keys.count("HINTS_ENABLED"), 1)
        self.assertEqual(keys.count("HINTS_DEFAULT_FREQUENCY"), 1)
        # A new request reads them again, so an admin change applies on the next page view.
        self.settings.set("HINTS_ENABLED", "0")
        with self.app.test_request_context("/findings"):
            self.assertFalse(hints.instance_enabled())

    # --- the atomic claim --------------------------------------------------------------------------------------

    def _claim(self, uid, frequency, now):
        from services import hints
        won = hints.claim_slot(self.db.session, uid, frequency, now)
        self.db.session.commit()
        return won

    def test_claim_per_frequency_won_and_lost(self):
        now = utcnow()
        cases = (
            # frequency, last shown, expected
            ("daily", None, True),
            ("daily", now - timedelta(hours=23), False),
            ("daily", now - timedelta(hours=24), True),   # the same boundary as is_due
            ("weekly", now - timedelta(days=6, hours=23), False),
            ("weekly", now - timedelta(days=7), True),
        )
        for frequency, shown, expected in cases:
            with self.subTest(frequency=frequency, shown=shown):
                self._set_user("h-user", hints_last_shown_at=shown)
                self.assertIs(self._claim("h-user", frequency, now), expected)
                self.assertEqual(self._user("h-user").hints_last_shown_at, now if expected else shown)

    def test_claim_for_session_frequency_follows_the_last_sign_in(self):
        now = utcnow()
        signed_in = now - timedelta(hours=2)
        for shown, last_login, expected in (
                (None, signed_in, True),                                  # nothing shown yet
                (signed_in - timedelta(days=1), signed_in, True),         # shown in an earlier sign-in
                (signed_in + timedelta(minutes=5), signed_in, False),     # already shown since this sign-in
                (signed_in + timedelta(minutes=5), None, True),           # no sign-in time: only the flag guards
        ):
            with self.subTest(shown=shown, last_login=last_login):
                self._set_user("h-user", hints_last_shown_at=shown, last_login=last_login)
                self.assertIs(self._claim("h-user", "session", now), expected)

    def test_the_session_claim_does_not_depend_on_the_server_time_zone(self):
        """`last_login` is written aware (as routes/auth.py does) into a naive column, in the connection's TimeZone."""
        from sqlalchemy import text, update
        from sqlalchemy.orm import Session
        from models import User
        from services import hints
        engine = self.db.engine
        now = utcnow()
        signed_in = now - timedelta(hours=2)
        for zone, hours_off in (("UTC", 0), ("Europe/Istanbul", 3), ("America/New_York", None)):
            for shown_after, expected in ((False, True), (True, False)):
                with self.subTest(zone=zone, shown_after_sign_in=shown_after):
                    shown = signed_in + timedelta(minutes=5) if shown_after else signed_in - timedelta(hours=1)
                    with Session(engine) as session:
                        session.execute(text("SELECT set_config('TimeZone', :zone, true)"), {"zone": zone})
                        session.execute(update(User).where(User.id == "h-user").values(
                            last_login=signed_in.replace(tzinfo=timezone.utc), hints_last_shown_at=shown))
                        stored = session.execute(text(
                            "SELECT last_login FROM dashboard_user WHERE id = 'h-user'")).scalar()
                        if hours_off is not None:  # the stored value really is local time, not UTC
                            self.assertEqual(stored - signed_in, timedelta(hours=hours_off))
                        else:
                            self.assertNotEqual(stored, signed_in)
                        self.assertIs(hints.claim_slot(session, "h-user", "session", now), expected)
                        session.rollback()

    def test_a_lost_claim_shows_nothing_and_records_nothing(self):
        from services import hints
        from models.dashboard import UserHint
        self._login("h-user")
        taken = utcnow() - timedelta(minutes=1)
        with mock.patch.object(hints, "claim_slot", return_value=False):
            response = self._next()
        self.assertEqual(response.status_code, 204)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(self.db.session.query(UserHint).count(), 0)
        self.assertIsNone(self._user("h-user").hints_last_shown_at)
        # The real thing: a slot taken a minute ago by another tab.
        self._set_user("h-user", hints_last_shown_at=taken)
        self.assertEqual(self._next().status_code, 204)
        self.assertEqual(self.db.session.query(UserHint).count(), 0)
        self.assertEqual(self._user("h-user").hints_last_shown_at, taken)

    def test_a_lost_session_claim_marks_the_session_done(self):
        from services import hints
        from models.dashboard import UserHint
        signed_in = utcnow() - timedelta(hours=1)
        self._set_user("h-user", hints_frequency="session", last_login=signed_in,
                       hints_last_shown_at=signed_in + timedelta(minutes=1))
        user = self._user("h-user")
        flags = {}
        self.assertFalse(hints.record_shown(user, hints.HINTS[0], flags))
        self.assertTrue(flags.get(hints.SESSION_FLAG))
        self.assertEqual(self.db.session.query(UserHint).count(), 0)
        # A won claim sets the flag too.
        self._set_user("h-user", hints_last_shown_at=None)
        flags = {}
        self.assertTrue(hints.record_shown(self._user("h-user"), hints.HINTS[0], flags))
        self.assertTrue(flags.get(hints.SESSION_FLAG))

    def test_a_session_card_shows_once_per_sign_in(self):
        self._set_user("h-user", hints_frequency="session", last_login=utcnow() - timedelta(hours=1))
        self._login("h-user")
        self.assertEqual(self._shown_key(self._next()), "findings-presets")
        self.assertEqual(self._next().status_code, 204)
        # A second tab: same cookie before the flag, but the stored slot is taken since the sign-in.
        other = self.app.test_client()
        self._login("h-user", client=other)
        self.assertEqual(self._next(client=other).status_code, 204)
        # A new sign-in (later last_login, a fresh session) gets its hint again.
        self._set_user("h-user", last_login=utcnow() + timedelta(seconds=1))
        fresh = self.app.test_client()
        self._login("h-user", client=fresh)
        self.assertEqual(self._shown_key(self._next(client=fresh)), "findings-not-listed")

    def test_a_page_without_a_hint_does_not_take_the_slot(self):
        from services import hints
        self._login("h-user")
        self.assertEqual(self._next(page="dashboard.index").status_code, 204)
        self.assertIsNone(self._user("h-user").hints_last_shown_at)
        # Every hint of the page seen: nothing to show, and the slot stays free for another page.
        for _ in hints.hints_for_page("dashboard.my_queue", "user"):
            self.assertIsNotNone(self._shown_key(self._next(page="dashboard.my_queue")))
            self._set_user("h-user", hints_last_shown_at=None)
        first = self._next(page="dashboard.my_queue")
        self.assertEqual(first.status_code, 204)
        self.assertIsNone(self._user("h-user").hints_last_shown_at)
        self.assertEqual(self._shown_key(self._next(page="dashboard.triage_queue")), "triage-order")

    def test_the_user_row_agrees_with_the_claim_and_no_flush_overwrites_it(self):
        from sqlalchemy import text
        from services import hints
        user = self._user("h-user")
        now = utcnow()
        self.assertTrue(hints.record_shown(user, hints.HINTS[0], {}, now))
        self.assertEqual(user.hints_last_shown_at, now)
        user.locale = "tr"  # an unrelated change flushed later must not bring back the old value
        self.db.session.commit()
        stored = self.db.session.execute(text("SELECT hints_last_shown_at FROM dashboard_user WHERE id = 'h-user'")
                                         ).scalar()
        self.assertEqual(stored, now)
        # The loser's object agrees as well, and its later commit does not touch the column.
        loser = self._user("h-user")
        self.assertFalse(hints.record_shown(loser, hints.HINTS[1], {}, now + timedelta(seconds=1)))
        self.assertEqual(loser.hints_last_shown_at, now)
        loser.locale = "en"
        self.db.session.commit()
        self.assertEqual(self._user("h-user").hints_last_shown_at, now)

    def test_reset_frees_the_slot_for_the_claim(self):
        self._login("h-user")
        self.assertEqual(self._shown_key(self._next()), "findings-presets")
        self.assertEqual(self._next().status_code, 204)
        self.client.post("/preferences/hints/reset")
        self.assertEqual(self._shown_key(self._next()), "findings-presets")

    def test_two_sessions_claim_one_slot(self):
        """Two real connections, genuinely concurrent: one wins, the other updates nothing."""
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier, Event
        import time
        from sqlalchemy import text
        from sqlalchemy.orm import Session
        from services import hints
        engine = self.db.engine  # resolved here: the pool's threads have no app context
        now = utcnow()

        def stored():
            with Session(engine) as check:
                return check.execute(text("SELECT hints_last_shown_at FROM dashboard_user WHERE id = 'h-user'")
                                     ).scalar()

        for frequency in ("daily", "weekly", "session"):
            with self.subTest(frequency=frequency, how="at the same moment"):
                self._set_user("h-user", hints_last_shown_at=None, last_login=now - timedelta(hours=1))
                barrier = Barrier(2, timeout=10)

                def claim(moment):
                    with Session(engine) as session:
                        session.execute(text("SET statement_timeout = '10s'"))
                        session.commit()
                        barrier.wait()
                        won = hints.claim_slot(session, "h-user", frequency, moment)
                        session.commit()
                        return won, moment

                with ThreadPoolExecutor(max_workers=2) as pool:
                    outcomes = [f.result(timeout=20) for f in
                                [pool.submit(claim, now), pool.submit(claim, now + timedelta(seconds=1))]]
                self.assertEqual(sorted(won for won, _ in outcomes), [False, True])
                self.assertEqual(stored(), next(moment for won, moment in outcomes if won))

            with self.subTest(frequency=frequency, how="the loser waits for the winner's open transaction"):
                self._set_user("h-user", hints_last_shown_at=None, last_login=now - timedelta(hours=1))
                first_claimed, second_started = Event(), Event()

                def first():
                    with Session(engine) as session:
                        session.execute(text("SET statement_timeout = '10s'"))
                        won = hints.claim_slot(session, "h-user", frequency, now)
                        first_claimed.set()
                        assert second_started.wait(timeout=10)
                        time.sleep(0.3)  # the second UPDATE is now blocked on this row
                        session.commit()
                        return won

                def second():
                    with Session(engine) as session:
                        session.execute(text("SET statement_timeout = '10s'"))
                        assert first_claimed.wait(timeout=10)
                        second_started.set()
                        won = hints.claim_slot(session, "h-user", frequency, now + timedelta(seconds=5))
                        session.commit()
                        return won

                with ThreadPoolExecutor(max_workers=2) as pool:
                    a, b = pool.submit(first), pool.submit(second)
                    self.assertTrue(a.result(timeout=20))
                    self.assertFalse(b.result(timeout=20))
                self.assertEqual(stored(), now)

    # --- what's new wins ---------------------------------------------------------------------------------------

    def test_never_on_the_page_of_the_whats_new_window_but_on_a_later_one(self):
        self._set_user("h-user", whats_new_dismissed_version=None)  # 0.7.2 and 0.7.3 entries pending
        self._login("h-user")
        page = self._get("/findings").data.decode()
        self.assertIn("data-whats-new-src", page)
        self.assertNotIn(HINT_SRC, page)
        # The window has had its turn this session; the next page may carry a hint (no quiet period).
        self.assertIn(HINT_SRC, self._get("/findings").data.decode())

    def test_the_hint_handler_runs_after_the_whats_new_one(self):
        """Flask runs after-request handlers in reverse registration order (routes/hints.py)."""
        funcs = [getattr(f, "func", f) for f in self.app.after_request_funcs[None]]  # blueprints wrap them
        names = [f.__module__ + "." + f.__name__ for f in funcs]
        # Registered first, so it runs last: after the what's-new window has (or has not) been placed.
        self.assertLess(names.index("routes.hints.add_placeholder"), names.index("routes.whats_new.add_window"))

    # --- preferences -------------------------------------------------------------------------------------------

    def test_preferences_page_shows_every_switch(self):
        self._login("h-user")
        html = self._get("/profile/").data.decode()
        for text in ("Show hints", "How often", "Kinds", "Don't show this again", "Turn off hints",
                     "Reset hints I have seen", "Hints for everyone"):
            self.assertIn(text, html)
        self.assertNotIn("data-hints-off-for-instance", html)
        self.settings.set("HINTS_ENABLED", "0")
        self.assertIn("data-hints-off-for-instance", self._get("/profile/").data.decode())
        self.assertIn('href="/profile/"', self._get("/findings").data.decode())  # sidebar link

    def test_saving_preferences(self):
        from services import hints
        self._login("h-user")
        resp = self.client.post("/preferences/hints", data={
            "enabled": "on", "frequency": "weekly", "kinds": ["use_case", "solution"], "next": "https://evil.test/"})
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith("/profile/#hints"))
        user = self._user("h-user")
        self.assertEqual((user.hints_enabled, user.hints_frequency, user.hints_kinds),
                         (True, "weekly", "use_case,solution"))
        self.client.post("/preferences/hints", data={"frequency": "", "kinds": list(hints.KINDS)})
        user = self._user("h-user")
        self.assertEqual((user.hints_enabled, user.hints_frequency, user.hints_kinds), (False, None, None))
        self.assertEqual(self.client.post("/preferences/hints", data={"frequency": "hourly"}).status_code, 400)
        self.assertEqual(self.client.post("/preferences/hints", data={"kinds": ["gossip"]}).status_code, 400)

    def test_admin_default_frequency_is_validated(self):
        self._login("h-admin")
        self.client.post("/config/settings/update", data={"HINTS_DEFAULT_FREQUENCY": "hourly"})
        self.assertIsNone(self.settings.get("HINTS_DEFAULT_FREQUENCY"))
        self.client.post("/config/settings/update", data={"HINTS_DEFAULT_FREQUENCY": "weekly"})
        self.assertEqual(self.settings.get("HINTS_DEFAULT_FREQUENCY"), "weekly")

    def test_text_follows_the_language(self):
        self._set_user("h-user", locale="tr")
        self._login("h-user")
        card = self._next().data.decode()
        self.assertIn("İpucu", card)
        self.assertIn("Bunu bir daha gösterme", card)

    def test_migration_161_runs_twice(self):
        from services.migration_service import _migrate_161_add_user_hints as m161
        m161(self.app)
        m161(self.app)
        self.assertIsNone(self._user("h-user").hints_enabled)


if __name__ == "__main__":
    unittest.main()
