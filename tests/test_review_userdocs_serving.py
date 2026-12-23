"""Review of the user guide infrastructure (review/userdocs, head 904ec46): the serving route and the link builder.
Each test fails on that head and passes once the finding in cloud/review-userdocs/REPORT.md is fixed.

- F6: `routes/userdocs.py` follows a symlink inside the built site. `safe_join` and `send_from_directory` do not resolve
  links, so a link that reaches the site (an image copy that kept it, a hand-edited image layer) is a read of any file
  the application can read, for every signed-in user. MkDocs copies content today, so this is defence in depth.
- F7: `services/userdocs_links.py` validates with `re.match(r'...$')`, and `$` also matches before a trailing newline:
  `split_target('findings/page\n')` is accepted and the link carries the newline.
"""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests.test_userdocs_serving import write_site


class LinkShapeTestCase(unittest.TestCase):

    def test_f7_a_page_path_with_a_trailing_newline_is_not_a_page_path(self):
        from services.userdocs_links import page_href, endpoint_href, split_target
        self.assertIsNone(page_href("en", "findings/page\n"))
        self.assertIsNone(page_href("en", "findings/page#status\n"))
        with self.assertRaises(ValueError):
            split_target("findings/page\n")
        link = endpoint_href({"a.b": {"target": ("findings/page", None), "by_arg": {}}}, "a.b", "en", "status\n")
        self.assertNotIn("\n", link)


class SymlinkTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.app.config["CACHE"] = None
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db, User
        cls.db = db
        db.create_all()
        user = User(id="rv-en", name="rv-en", email="rv-en@example.com")
        user.role, user.locale = "user", "en"
        db.session.add(user)
        db.session.commit()
        cls.tmp = Path(tempfile.mkdtemp(prefix="review-userdocs-site-"))
        cls.site = cls.tmp / "site"
        write_site(cls.site)
        cls.outside = cls.tmp / "outside-the-site.txt"
        cls.outside.write_text("OUTSIDE-THE-SITE", encoding="utf-8")
        os.symlink(cls.outside, cls.site / "en" / "linked.txt")
        os.symlink(cls.tmp, cls.site / "en" / "linked-dir")
        cls.app.config["USERDOCS_SITE_DIR"] = str(cls.site)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)
        cls.db.session.remove()
        cls.ctx.pop()

    def test_f6_a_symlink_inside_the_site_is_not_followed_out_of_it(self):
        from flask_babel import refresh
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess["_user_id"] = "rv-en"
            sess["_fresh"] = True
        for path in ("/docs/en/linked.txt", "/docs/en/linked-dir/outside-the-site.txt"):
            with self.subTest(path=path):
                refresh()
                response = client.get(path)
                self.assertNotIn(b"OUTSIDE-THE-SITE", response.get_data())
                self.assertEqual(response.status_code, 404)


if __name__ == "__main__":
    unittest.main()
