"""Review of the user guide infrastructure (review/userdocs, head 904ec46): the screenshot capture. Fixed in
cloud/fix-userdocs.

F8: the capture app inherited the machine's environment. The seed pins eight settings (tests/userdocs/seed.py SETTINGS);
every other setting that falls back to an environment variable showed that variable's value on its settings page. A
shot of any settings page taken on a machine with the usual variables set (DASHBOARD_URL, GITLAB_URL, KEYCLOAK_URL,
JIRA_URL, SIEM_HOST, ...) puts real hosts into the PNG, which ships in the in-app guide, the offline zip and the public
site; check_public cannot look inside an image.

The fix (organizer decision): the capture builds, seeds and serves the app inside `seed.capture_environment()`, which
reduces `os.environ` to an explicit allow-list (`CAPTURE_ENV_KEEP`: what Python, the browser and the disposable
database need) plus fixed pins (`CAPTURE_ENV_PINS`), and puts the machine's environment back afterwards.
tests/userdocs/test_shots.py runs the whole capture in it.

The tests here:

- a canary for every setting of the dashboard (every key of inventory.json "settings", not a hand list, plus the 17
  variables the review found leaking), set before the capture, never appears on the ten settings pages of the admin or
  on the pages of the three shots;
- the allow-list names no setting of the dashboard (a setting kept by name would be a leak waiting for a value), and
  the pins name only DEFAULT_LOCALE of them (the locale, pinned to English);
- the environment is the allow-list while the block runs, and the machine's environment is back afterwards.
"""
import json
import os
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support
from tests.userdocs import seed

ROOT = Path(__file__).resolve().parent.parent
#: The 17 variables the review found on the settings pages of a machine that sets them (kept as a floor; the canaries
#: below are every setting of the dashboard).
ENV_KEYS = ("CUSTOM_OPENAI_ENDPOINT", "DASHBOARD_URL", "GITLAB_URL", "INTEL_FEED_URL", "JIRA_EMAIL", "JIRA_URL",
            "KEYCLOAK_CLIENT_ID", "KEYCLOAK_REALM", "KEYCLOAK_URL", "MAIL_USERNAME", "MANUAL_SCAN_CALLBACK_BASE_URL",
            "SCAN_REPORT_TSA_URL", "SCAN_REPORT_TSA_USERNAME", "SIEM_HOST", "VULN_INTEL_EPSS_URL",
            "VULN_INTEL_KEV_URL", "VULN_INTEL_OSV_BASE_URL")
#: The SCM Integration tab is gone (INTG-SCM-TAB-RETIRE-01 part D). Its canary keys (GITLAB_URL, JIRA_EMAIL, JIRA_URL,
#: all still in ENV_KEYS) are now shown only by the Legacy settings card on Integrations > Connections, with a source
#: and never an environment value; that page and Connected features are walked through userdocs/shots.yml below.
CATEGORIES = ("advisory", "ai-review", "application", "authentication", "branding", "mail", "scans",
              "siem", "threat-intel")
CANARY = re.compile(r"ENVLEAK_\w+")


def setting_keys():
    """Every setting key of the dashboard, from the inventory the lint checks pages against."""
    inventory = json.loads((ROOT / "userdocs" / "inventory.json").read_text(encoding="utf-8"))
    return sorted(inventory["settings"])


def shown_setting_keys():
    """The settings some page of the dashboard shows (an inventory entry with a page). The others are read from the
    environment only (DATABASE_URL, PYTEST_CURRENT_TEST, ...): no page names them."""
    inventory = json.loads((ROOT / "userdocs" / "inventory.json").read_text(encoding="utf-8"))
    return sorted(key for key, entry in inventory["settings"].items() if entry.get("page"))


def canaries():
    """A canary value for every environment variable the dashboard could read as a setting, except the few the
    harness itself needs (the database) or pins."""
    names = set(setting_keys()) | set(ENV_KEYS)
    names -= seed.CAPTURE_ENV_KEEP | set(seed.CAPTURE_ENV_PINS)
    return {name: f"ENVLEAK_{name}" for name in sorted(names)}


class CaptureEnvironmentTestCase(unittest.TestCase):

    def test_f8_a_page_of_the_capture_shows_nothing_of_the_machines_environment(self):
        sentinel = canaries()
        self.assertGreater(len(sentinel), 200)       # the inventory's settings, not a short hand list
        leaks, visited, database_url = {}, 0, ""
        shots = yaml.safe_load((ROOT / "userdocs" / "shots.yml").read_text(encoding="utf-8"))
        pages = [("admin", f"/config/settings/{category}") for category in CATEGORIES]
        pages += [(shot.get("role", "user_maintainer"), shot["url"]) for shot in shots["shots"]]
        with mock.patch.dict(os.environ, sentinel):
            with seed.capture_environment():
                pg_support.reset_schema()
                from app import create_app
                app = create_app()
                app.debug = True
                seed.install_sign_in(app)
                seed.seed(app)
                database_url = os.environ["DATABASE_URL"]       # kept for the harness; no page may show it
                self.assertTrue(database_url)
                for role in sorted({role for role, _url in pages}):
                    client = app.test_client()
                    if role != "anon":       # the signed-out role: the capture never signs it in (shoot.py ANON)
                        self.assertEqual(client.get(f"/auth/dev_login?as={role}").status_code, 302, role)
                    for _role, url in (page for page in pages if page[0] == role):
                        response = client.get(url)
                        self.assertEqual(response.status_code, 200, f"{role} {url}")
                        text = response.get_data(as_text=True)
                        found = sorted(set(CANARY.findall(text)))
                        if database_url in text or "lifecycle_test" in text:
                            found.append("DATABASE_URL")
                        visited += 1
                        if found:
                            leaks[url] = found
        self.assertEqual(leaks, {}, "values of the machine's environment are on pages the capture photographs")
        self.assertEqual(visited, len(pages))

    def test_the_allow_list_names_no_setting_of_the_dashboard(self):
        settings = set(shown_setting_keys())
        self.assertGreater(len(settings), 150)
        self.assertEqual(sorted(seed.CAPTURE_ENV_KEEP & settings), [])
        # the two settings the capture pins on purpose: the mode (development, which the sign-in wrapper needs) and the
        # locale (English), the same on every machine
        self.assertEqual(sorted(set(seed.CAPTURE_ENV_PINS) & settings), ["APP_MODE", "DEFAULT_LOCALE"])
        self.assertEqual(set(seed.CAPTURE_ENV_KEEP) & set(seed.CAPTURE_ENV_PINS), set())

    def test_the_environment_is_the_allow_list_inside_and_the_machines_again_after(self):
        extra = {"ENVLEAK_ANY_NAME_AT_ALL": "x", "GITLAB_URL": "ENVLEAK_GITLAB_URL", "HTTPS_PROXY": "ENVLEAK_PROXY"}
        with mock.patch.dict(os.environ, extra):
            before = dict(os.environ)
            with seed.capture_environment():
                inside = dict(os.environ)
                self.assertTrue(set(inside) <= set(seed.CAPTURE_ENV_KEEP) | set(seed.CAPTURE_ENV_PINS), sorted(inside))
                for key, value in seed.CAPTURE_ENV_PINS.items():
                    self.assertEqual(inside.get(key), value, key)
                for key in extra:
                    self.assertNotIn(key, inside)
            self.assertEqual(dict(os.environ), before)

    def test_the_environment_is_given_back_when_the_block_fails(self):
        with mock.patch.dict(os.environ, {"ENVLEAK_X": "1"}):
            before = dict(os.environ)
            with self.assertRaises(RuntimeError):
                with seed.capture_environment():
                    raise RuntimeError("the capture failed")
            self.assertEqual(dict(os.environ), before)


if __name__ == "__main__":
    unittest.main()
