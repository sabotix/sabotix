"""The `refs` field: escaped, linkified, and collapsed.

It used to be printed with |safe. Across 77,065 findings that carry
references there is not a single HTML tag, so |safe bought nothing and
risked everything -- and it actively broke output: Apache mailing-list
URLs end in `@<dev.mail.archive>`, which a browser parses as an unknown
tag and silently drops, truncating the line. Scanners emit no anchors
either, so every URL was plain text the reader had to select and copy.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class LinkifyRefsTestCase(unittest.TestCase):

    def setUp(self):
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.f = self.app.jinja_env.filters["linkify_refs"]

    def tearDown(self):
        self.ctx.pop()

    def test_markup_in_the_field_is_escaped_not_executed(self):
        out = str(self.f('<script>alert(1)</script> https://ok.example/x'))
        self.assertNotIn('<script>', out)
        self.assertIn('&lt;script&gt;', out)

    def test_bare_urls_become_links(self):
        out = str(self.f('https://nvd.nist.gov/vuln/detail/CVE-2025-66566'))
        self.assertIn('<a href="https://nvd.nist.gov/vuln/detail/CVE-2025-66566"', out)
        self.assertIn('rel="noopener noreferrer"', out)
        self.assertIn('target="_blank"', out)

    def test_query_string_ampersands_survive(self):
        out = str(self.f('https://www.cve.org/CVERecord?id=CVE-2025-66566&x=1'))
        self.assertIn('id=CVE-2025-66566&amp;x=1', out)
        self.assertNotIn('&x=1"', out, "a raw & in an attribute is invalid HTML")

    def test_angle_brackets_inside_a_url_are_not_swallowed(self):
        """The bug |safe was hiding: a browser ate `<dev.mail.archive>`."""
        out = str(self.f('https://lists.apache.org/thread.html/395cb6b@<dev.mail.archive>'))
        self.assertIn('&lt;dev.mail.archive&gt;', out)

    def test_trailing_punctuation_stays_out_of_the_href(self):
        out = str(self.f('see https://example.com/a.'))
        self.assertIn('href="https://example.com/a"', out)
        self.assertTrue(out.rstrip().endswith('.'))

    def test_empty_is_empty(self):
        self.assertEqual('', str(self.f('')))
        self.assertEqual('', str(self.f(None)))


if __name__ == "__main__":
    unittest.main()
