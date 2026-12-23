"""
TEST-ENV: the suite does not read the developer's .env.

A .env carries real tokens (GitLab, Keycloak, SMTP) and behaviour-changing
filters (EXCLUDED_TYPES, INCLUDED_PROJECTS). Loading it made results depend on
the machine -- test_bulk_issue_creation passed only where a real
GITLAB_API_TOKEN sat in .env -- and let a test that forgot a mock use a real
token. A test that needs an environment variable sets it itself.
"""
import ast
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class EnvIsolationTest(unittest.TestCase):

    def test_conftest_turns_dotenv_off_before_the_app_is_imported(self):
        self.assertEqual(os.environ.get("SECOPS_SKIP_DOTENV"), "1")

    def test_app_calls_load_dotenv_only_behind_the_flag(self):
        with open(os.path.join(ROOT, "app.py")) as fh:
            tree = ast.parse(fh.read())
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and getattr(n.func, "id", getattr(n.func, "attr", None)) == "load_dotenv"]
        self.assertEqual(len(calls), 1)
        guarded = [n for n in ast.walk(tree) if isinstance(n, ast.If)
                   and "SECOPS_SKIP_DOTENV" in ast.unparse(n.test)
                   and any(c in list(ast.walk(n)) for c in calls)]
        self.assertEqual(len(guarded), 1, "load_dotenv() must sit under `if not os.environ.get('SECOPS_SKIP_DOTENV')`")

    def test_no_dotenv_value_reached_the_suite(self):
        """Keys the suite never sets must be absent unless the shell exported them, not filled from .env."""
        from dotenv import dotenv_values
        path = os.path.join(ROOT, ".env")
        if not os.path.exists(path):
            self.skipTest("no .env in this checkout; nothing could leak")
        leaked = [k for k, v in dotenv_values(path).items()
                  if v and os.environ.get(k) == v and k not in _FORCED_BY_CONFTEST]
        self.assertEqual(leaked, [], "these .env values reached the test process")


#: Keys tests/conftest.py forces itself; equal values there are not a leak.
_FORCED_BY_CONFTEST = frozenset({
    "DATABASE_URL", "NATIVE_DATABASE_URL", "API_KEY", "FLASK_SECRET_KEY", "APP_MODE", "MAIL_SERVER", "CACHE_TYPE",
    "VALKEY_URL", "CACHE_REDIS_URL", "REDIS_URL", "DISABLE_SCHEDULER", "DEFAULT_LOCALE",
    "SECOPS_SKIP_DOTENV",
})


if __name__ == "__main__":
    unittest.main()
