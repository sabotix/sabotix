"""SEC-07 class, `/changelog`: a page that cannot be built names what failed, never the exception's own text.

The route rendered ``f"<p>Error loading changelog: {e}</p>"`` straight into the page (and into the ``?partial=1``
answer), so whatever the exception carried -- a file path, an internal host, a credential in a URL -- reached every
signed-in user. It now shows a fixed text with a reference; the exception is in the log under the same reference.
"""
import logging
import os
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

SECRET = "glpat-FAKE-chlog-0929 /srv/app/CHANGELOG.md"
REFERENCE = re.compile(r"Could not load the changelog \(reference ([0-9a-f]{12})\)")


class ChangelogErrorTextTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.app.config["CACHE"] = None
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from models import db, User
            db.create_all()
            user = User(id="dev_changelog", name="Dev Changelog", email="dev_changelog@test.com")
            user.role = "developer"
            db.session.add(user)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        # A successful render is cached per process (routes.dashboard._rendered_changelog), and a cached page never
        # reaches the renderer the tests make fail. Start each test with nothing cached.
        from routes import dashboard
        dashboard._CHANGELOG_HTML_CACHE.clear()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = "dev_changelog"
            sess["_fresh"] = True

    def _assert_hidden(self, url):
        # A plain handler, not assertLogs: the page is checked first, so a red run shows the leak itself.
        records = []
        handler = logging.Handler(level=logging.ERROR)
        handler.emit = lambda record: records.append(logging.Formatter().format(record))
        root = logging.getLogger()
        root.addHandler(handler)
        try:
            with patch("markdown.markdown", side_effect=RuntimeError(SECRET)):
                res = self.client.get(url)
        finally:
            root.removeHandler(handler)
        body = res.get_data(as_text=True)
        self.assertNotIn("glpat-FAKE", body)
        self.assertNotIn("/srv/app", body)
        shown = REFERENCE.search(body)
        self.assertIsNotNone(shown, body[:500])
        self.assertTrue(any(shown.group(1) in line and "glpat-FAKE" in line for line in records),
                        "the log keeps the exception under the same reference")

    def test_the_page_shows_a_reference_not_the_exception(self):
        self._assert_hidden("/changelog")

    def test_the_partial_shows_a_reference_not_the_exception(self):
        self._assert_hidden("/changelog?partial=1")

    def test_the_changelog_still_renders(self):
        res = self.client.get("/changelog?partial=1")
        self.assertEqual(res.status_code, 200)
        self.assertIn("Changelog", res.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
