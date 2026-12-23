"""AIR-05: Renovate MR tracking refreshes only when `RENOVATE_REFRESH_ENABLED` is on (default off).

The refresh went to GitLab at startup and every 10 minutes on every install with a GitLab app token, with no way to
turn it off. The switch is read on every run, so a change takes effect without a restart; while it is off the refresh
makes no GitLab call and records nothing, and the Renovate page says tracking is off instead of showing stale data
without explanation. User decision (2026-09-29): off by default, production included, no migration keeps it on.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support


class RenovateRefreshSwitchTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        self.db = db
        db.create_all()
        admin = User(id="admin_air05", name="Admin AIR05", email="admin_air05@test.com")
        admin.role = "admin"
        db.session.add(admin)
        db.session.commit()
        self.gitlab = self.app.config["GITLAB_SERVICE"]
        self.settings = self.app.config["SETTINGS_SERVICE"]

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _switch(self, value):
        self.settings.set("RENOVATE_REFRESH_ENABLED", value)

    def _refresh(self):
        from routes.renovate import refresh_renovate_cache
        with patch.object(self.gitlab, "get_app_token", return_value="app-token") as token, \
             patch.object(self.gitlab, "get_renovate_mrs", return_value=[]) as mrs:
            refresh_renovate_cache(self.app)
        return token, mrs

    def _job_runs(self):
        from models.dashboard import ScheduledJobRun
        return self.db.session.query(ScheduledJobRun).count()

    # -- the refresh ---------------------------------------------------------------

    def test_off_by_default_makes_no_gitlab_call_and_records_nothing(self):
        before = self._job_runs()
        token, mrs = self._refresh()
        token.assert_not_called()
        mrs.assert_not_called()
        self.assertEqual(self._job_runs(), before)

    def test_on_refreshes_as_before(self):
        self._switch("1")
        token, mrs = self._refresh()
        token.assert_called_once()
        mrs.assert_called_once()

    def test_the_switch_is_read_on_every_run(self):
        self._switch("1")
        self._refresh()[1].assert_called_once()
        self._switch("0")
        self._refresh()[1].assert_not_called()

    # -- the Renovate page ---------------------------------------------------------

    def _page(self):
        with self.app.test_client() as client:
            with client.session_transaction() as sess:
                sess["_user_id"] = "admin_air05"
                sess["_fresh"] = True
            with patch.object(self.gitlab, "get_app_token", return_value="app-token"), \
                 patch.object(self.gitlab, "get_renovate_mrs", return_value=[]) as mrs:
                response = client.get("/renovate")
        return response, mrs

    def test_the_page_says_tracking_is_off_and_does_not_refresh(self):
        response, mrs = self._page()
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn("Renovate tracking is off", body)
        self.assertIn("Integrations › Connected features › Dependency updates", body)
        mrs.assert_not_called()

    def test_the_page_has_no_note_when_tracking_is_on(self):
        self._switch("1")
        response, _ = self._page()
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("Renovate tracking is off", response.get_data(as_text=True))

    # -- the settings page ---------------------------------------------------------

    def test_the_switch_is_on_connected_features_with_its_help_text(self):
        with self.app.test_client() as client:
            with client.session_transaction() as sess:
                sess["_user_id"] = "admin_air05"
                sess["_fresh"] = True
            body = client.get("/config/connected-features").get_data(as_text=True)
            old_tab = client.get("/config/settings/scm-integration")
        self.assertIn('name="RENOVATE_REFRESH_ENABLED"', body)
        self.assertIn("Renovate MR tracking stops refreshing", body)
        # The SCM Integration tab is gone (INTG-SCM-TAB-RETIRE-01 part D): its address redirects to the switches.
        self.assertEqual(old_tab.status_code, 301)
        self.assertTrue(old_tab.headers["Location"].endswith("/config/connected-features#integration-switches"))

    def test_the_empty_state_links_to_the_switch_for_an_admin(self):
        response, _ = self._page()
        self.assertIn('/config/connected-features#dependency-updates', response.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
