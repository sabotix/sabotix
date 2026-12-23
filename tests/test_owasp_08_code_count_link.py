"""OWASP-08: a code-scope count on /standards and the list its link opens are the same set.

The count matched a category by tag, description or mapped CWE, but the badge, "View N Findings" and "View All"
linked to `/findings?q=OWASP-A0x:2025`, a free-text search. That missed a finding counted by its CWE alone, and listed
one whose title mentions the tag, or a dependency finding carrying it. The links now use `owasp=<code>`, read by
`read_finding_filters()` and applied with the same condition the count uses.
"""
import os
import re
import sys
import unittest
from datetime import date
from html import unescape
from urllib.parse import parse_qsl, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class Owasp08Test(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from services.taxonomy_service import TaxonomyService
        TaxonomyService.invalidate_cache()
        from models import db, User
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        self.db = db
        self.admin = User(id="owasp08-admin", name="Admin", email="admin@owasp08.test")
        self.admin.role = "admin"
        portfolio = NativeProduct(name="owasp08")
        db.session.add_all([self.admin, portfolio])
        db.session.flush()
        project = NativeProject(name="owasp08-project", prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name="prod", product_id=project.id)
        tool = NativeScanTool(name="Semgrep")
        db.session.add_all([env, tool])
        db.session.flush()
        self.test_id = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        db.session.add(self.test_id)
        db.session.commit()
        self.test_id = self.test_id.id
        # A01 Broken Access Control: counted by tag, by CWE only (the old link missed it), by description.
        self._finding("idor by tag", tags=["OWASP-A01:2025"])
        self._finding("csrf by cwe only", cwe="352")
        self._finding("described", description="Mapped to OWASP-A01:2025 by the scanner.")
        # Not counted, but the old free-text link listed them.
        self._finding("title says OWASP-A01:2025")
        self._finding("library tagged", tags=["OWASP-A01:2025", "sca"], source_type="package")
        # Not counted and not listed.
        self._finding("fixed", tags=["OWASP-A01:2025"], active=False, mitigated=date.today())
        # A05 Injection by CWE.
        self._finding("sqli", cwe="89")
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin.id
            sess["_fresh"] = True

    def tearDown(self):
        from services.taxonomy_service import TaxonomyService
        TaxonomyService.invalidate_cache()
        self.db.session.remove()
        self.ctx.pop()

    def _finding(self, title, cwe=None, tags=None, source_type="sast", **kw):
        from models.native import NativeFinding
        from models.dashboard import FindingClassification
        kw.setdefault("active", True)
        f = NativeFinding(test_id=self.test_id, title=title, severity="High", cwe=cwe, file_path="app/x.py",
                          line=1, date=date.today(), tags=tags or [], **kw)
        self.db.session.add(f)
        self.db.session.flush()
        if source_type:
            self.db.session.add(FindingClassification(finding_id=f.id, source_type=source_type))
        self.db.session.commit()
        return f.id

    def _page(self, path):
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200, path)
        return unescape(resp.get_data(as_text=True))

    def _listed(self, href):
        """The ids /findings lists for `href`, through the one reader and the service."""
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import read_finding_filters
        query = urlsplit(href).query
        service = self.app.config.get("FINDINGS_SERVICE") or self.app.config["DOJO_SERVICE"]
        with self.app.test_request_context(f"/findings?{query}"):
            filters = read_finding_filters(MultiDict(parse_qsl(query)), self.admin)
            rows, total = service.get_all_findings(page=1, per_page=500, **filters)
        return {r["id"] for r in rows}, total

    def test_every_index_badge_lists_exactly_its_count(self):
        html = self._page("/standards/owasp")
        badges = re.findall(r'<a href="(/findings\?[^"]+)"[^>]*>\s*(\d+) findings?\s*</a>', html)
        self.assertEqual({dict(parse_qsl(urlsplit(h).query)).get("owasp") for h, _n in badges}, {"A01", "A05"})
        for href, count in badges:
            with self.subTest(href):
                ids, total = self._listed(href)
                self.assertEqual((len(ids), total), (int(count), int(count)))
        a01 = next(int(n) for h, n in badges if "owasp=A01" in h)
        self.assertEqual(a01, 3)

    def test_the_detail_page_links_list_the_count(self):
        html = self._page("/standards/owasp/2025/A01")
        hrefs = set(re.findall(r'href="(/findings\?owasp=A01[^"]*)"', html))
        self.assertTrue(hrefs, "the detail page links to the owasp filter")
        self.assertNotIn("q=OWASP-A01", html)
        for href in hrefs:
            with self.subTest(href):
                self.assertEqual(self._listed(href)[1], 3)

    def test_the_value_is_normalised_and_a_garbled_one_refused(self):
        for value in ("A01", "a1", "A1", "OWASP-A01:2025", "a01:2025"):
            with self.subTest(value):
                self.assertEqual(self._listed(f"/findings?owasp={value}")[1], 3)
        self.assertEqual(self._listed("/findings?owasp=A11")[1], 0, "a code with no category lists nothing")
        self.assertEqual(self.client.get("/findings?owasp=injection").status_code, 400)

    def test_the_filter_is_carried_by_all_three_tabs_and_removable(self):
        html = self._page("/findings?owasp=A01&severity=High")
        self.assertIn('<input type="hidden" name="owasp" value="A01">', html)
        self.assertIn("OWASP A01:2025", html)
        self.assertIn("?severity=High", html)          # the chip's remove link keeps the other filters
        self.assertIn("Clear all", html)
        for path in ("/triage?owasp=A01", "/my-queue?owasp=A01"):
            with self.subTest(path):
                self.assertIn('<input type="hidden" name="owasp" value="A01">', self._page(path))

    def test_select_all_matching_resolves_the_same_set(self):
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import read_finding_filters
        from services.findings_service import FindingsService
        with self.app.test_request_context():
            filters = read_finding_filters(MultiDict({"owasp": "A01"}), self.admin)
            _rows, total = FindingsService(self.db.session).get_all_findings(page=1, per_page=50, **filters)
        self.assertEqual(total, 3)

    def test_the_index_has_no_inline_script(self):
        html = self._page("/standards/owasp")
        body = html[html.index('id="standardSearchInput"'):]
        self.assertNotRegex(body, r"<script>\s*document\.addEventListener")
        js = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "static", "js", "secops.js")).read()
        self.assertIn("function initCardFilter(", js)


if __name__ == "__main__":
    unittest.main()
