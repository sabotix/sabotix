"""OWASP-09a: OWASP links stay inside the app, the full CWE mapping, the `cwe` filter.

- Finding page: the OWASP card links only to /standards/owasp/2025/<code>.
- Standards detail page: no owasp.org button in the header; a translated source
  line at the end of the sidebar carries the 2025 page.
- The full CWE mapping lists every CWE of CWE_TO_OWASP_2025 for the category,
  and each count is the set its link lists (`/findings?cwe=<n>&category=code`).
- `/findings?cwe=`: CWE-89, cwe-89 and 89 are the same filter, anything else is
  a 400; the bulk action resolves the same set; a removable chip on the workbench.
- The light-only badge classes are gone from both standards pages.
"""
import os
import re
import sys
import unittest
from datetime import date
from html import unescape

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

A01_2025_PAGE = "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/"


class Owasp09TestCase(unittest.TestCase):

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

        from models import db as _db, User
        from models.native import (
            NativeAppUser, NativeProduct, NativeProject, NativeEngagement,
            NativeEnvironment, NativeScanTool, NativeTest,
        )
        self.db = _db
        self.tr = User(id="tr-admin", name="TR Admin", email="tr@test.com")
        self.tr.role, self.tr.locale = "admin", "tr"
        self.en = User(id="en-admin", name="EN Admin", email="en@test.com")
        self.en.role, self.en.locale = "admin", "en"
        self.db.session.add_all([self.tr, self.en])
        self.db.session.flush()
        self.db.session.add_all([
            NativeAppUser(email="tr@test.com", first_name="TR", last_name="", username="tr-admin"),
            NativeAppUser(email="en@test.com", first_name="EN", last_name="", username="en-admin"),
        ])
        pt = NativeProduct(name="Type A")
        self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name="Prod A", prod_type_id=pt.id)
        self.db.session.add(prod); self.db.session.flush()
        eng = NativeEngagement(name="Proj A", product_id=prod.id)
        self.db.session.add(eng); self.db.session.flush()
        env = NativeEnvironment(name="prod", project_id=eng.id, product_id=prod.id)
        self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Semgrep")
        self.db.session.add(tool); self.db.session.flush()
        self.test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(self.test_obj)
        self.db.session.commit()

    def tearDown(self):
        from services.taxonomy_service import TaxonomyService
        TaxonomyService.invalidate_cache()
        self.db.session.remove()
        self.ctx.pop()

    # --- helpers -------------------------------------------------------------

    def _finding(self, title, cwe=None, tags=None, source_type="sast", **kw):
        from models.native import NativeFinding
        from models.dashboard import FindingClassification
        kw.setdefault("active", True)
        f = NativeFinding(test_id=self.test_obj.id, title=title, severity="High", cwe=cwe,
                          file_path="app/views.py", line=3, date=date.today(), tags=tags or [], **kw)
        self.db.session.add(f); self.db.session.flush()
        if source_type:
            self.db.session.add(FindingClassification(finding_id=f.id, source_type=source_type))
        self.db.session.commit()
        return f.id

    def _get(self, user, path):
        # The app context pushed in setUp keeps Babel's locale in `g`; without
        # this the second user gets the first one's language.
        from flask_babel import refresh
        refresh()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True
        return self.client.get(path)

    def _page(self, user, path):
        resp = self._get(user, path)
        self.assertEqual(resp.status_code, 200, path)
        return unescape(resp.get_data(as_text=True))

    def _cwe_352_fixture(self):
        """Three open code findings with CWE-352, and three that must not count."""
        expected = {
            self._finding("csrf a", cwe="352"),
            self._finding("csrf b", cwe="352"),
            self._finding("csrf c", cwe="CWE-352"),
        }
        self._finding("csrf fixed", cwe="352", active=False, mitigated=date.today())
        self._finding("csrf false positive", cwe="352", false_p=True)
        self._finding("csrf in a library", cwe="352", tags=["sca"], source_type="package")
        self._finding("path traversal", cwe="22")
        return expected

    def _listed(self, user, query):
        """The ids /findings would list for `query`, through the same reader and service."""
        from urllib.parse import parse_qsl
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import read_finding_filters
        service = self.app.config.get("FINDINGS_SERVICE") or self.app.config["DOJO_SERVICE"]
        with self.app.test_request_context(f"/findings?{query}"):
            filters = read_finding_filters(MultiDict(parse_qsl(query)), user)
            rows, _total = service.get_all_findings(page=1, per_page=500, **filters)
        return {r["id"] for r in rows}

    # --- finding page --------------------------------------------------------

    def test_finding_card_links_only_to_our_guide_page(self):
        fid = self._finding("csrf", cwe="352", tags=["OWASP-A01:2025"])
        for user in (self.tr, self.en):
            html = self._page(user, f"/finding/{fid}")
            self.assertNotIn("owasp.org", html)
            links = re.findall(r'<a href="([^"]+)"[^>]*data-owasp-guide-link', html)
            self.assertEqual(links, ["/standards/owasp/2025/A01", "/standards/owasp/2025/A01"])
            self.assertIn(">A01: Broken Access Control</a>", html)

    # --- detail page ---------------------------------------------------------

    def test_detail_page_cites_owasp_as_source_only(self):
        html = self._page(self.tr, "/standards/owasp/2025/A01")
        # The source line in the header, plus the licence footer's link to the edition (OWASP licence note).
        self.assertEqual(html.count("owasp.org"), 2)
        source = re.search(r'<div[^>]*data-owasp-source>\s*<a href="([^"]+)" target="_blank" rel="noopener noreferrer"', html)
        self.assertIsNotNone(source)
        self.assertEqual(source.group(1), A01_2025_PAGE)
        self.assertIn("Kaynak: OWASP Top 10:2025", html)
        self.assertNotIn("Official OWASP Docs", html)
        en = self._page(self.en, "/standards/owasp/2025/A01")
        self.assertIn("Source: OWASP Top 10:2025", en)

    def test_full_mapping_lists_every_cwe_of_the_category(self):
        from services.standards_data import CWE_TO_OWASP_2025
        for code in ("A01", "A05"):
            with self.subTest(code=code):
                html = self._page(self.en, f"/standards/owasp/2025/{code}")
                expected = sorted(n for n, codes in CWE_TO_OWASP_2025.items() if code in codes)
                section = html[html.index("data-cwe-mapping"):]
                listed = [int(n) for n in re.findall(r'<li [^>]*data-cwe="(\d+)"', section)]
                self.assertEqual(listed, expected)
                self.assertIn(f"Official CWE mapping ({len(expected)})", html)
        tr = self._page(self.tr, "/standards/owasp/2025/A01")
        self.assertIn(f"Resmî CWE eşlemesi ({sum(1 for c in CWE_TO_OWASP_2025.values() if 'A01' in c)})", tr)

    def test_mapping_count_is_the_set_its_link_lists(self):
        expected = self._cwe_352_fixture()
        html = self._page(self.en, "/standards/owasp/2025/A01")
        row = re.search(r'data-cwe="352".*?</li>', html, re.S).group(0)
        link = re.search(r'<a href="([^"]+)"[^>]*data-cwe-count[^>]*>(\d+)</a>', row)
        self.assertIsNotNone(link, row)
        href, count = link.group(1).replace("&amp;", "&"), int(link.group(2))
        self.assertEqual(count, 3)
        self.assertEqual(href, "/findings?cwe=352&category=code")
        self.assertEqual(self._listed(self.en, href.split("?", 1)[1]), expected)
        # A CWE with no open code finding shows 0, unlinked.
        row_918 = re.search(r'data-cwe="918".*?</li>', html, re.S).group(0)
        self.assertIn(">0</span>", row_918)
        # CVP-09: the CWE id opens the CWE page; only the count stays unlinked.
        self.assertNotRegex(row_918, r'<a [^>]*data-cwe-count')
        self.assertEqual(re.findall(r'<a href="([^"]+)"', row_918), ["/cwe/918"])
        # The page itself lists the same findings.
        page = self._page(self.en, href)
        for fid in expected:
            self.assertIn(f"/finding/{fid}", page)

    def test_mapping_hidden_in_dependency_scope(self):
        html = self._page(self.en, "/standards/owasp/2025/A03?scope=dependency")
        self.assertNotIn("data-cwe-mapping", html)

    # --- the cwe filter -------------------------------------------------------

    def test_cwe_filter_normalises_its_value(self):
        expected = self._cwe_352_fixture()
        for value in ("352", "CWE-352", "cwe-352", " CWE-352 "):
            with self.subTest(value=value):
                from urllib.parse import quote
                self.assertEqual(self._listed(self.en, f"cwe={quote(value)}&category=code"), expected)
        # Without the code scope the library finding is listed too.
        self.assertEqual(len(self._listed(self.en, "cwe=352")), 4)

    def test_invalid_cwe_is_a_400(self):
        for value in ("abc", "CWE-", "0", "89x", "CWE-89,79", "1234567"):
            with self.subTest(value=value):
                from urllib.parse import quote
                self.assertEqual(self._get(self.en, f"/findings?cwe={quote(value)}").status_code, 400)

    def test_workbench_shows_a_removable_cwe_chip(self):
        self._cwe_352_fixture()
        html = self._page(self.tr, "/findings?cwe=352&category=code")
        chip = re.search(r'<span>CWE-352</span>\s*<a href="([^"]+)"', html)
        self.assertIsNotNone(chip)
        remove = chip.group(1).replace("&amp;", "&")
        self.assertNotIn("cwe=", remove)
        self.assertIn("category=code", remove)
        self.assertIn("Kategori: Kod", html)
        self.assertIn('<input type="hidden" name="cwe" value="352">', html)

    def test_bulk_action_acts_on_the_listed_set(self):
        from models.native import NativeFinding
        expected = self._cwe_352_fixture()
        listed = self._listed(self.en, "cwe=352&category=code")
        self.assertEqual(listed, expected)
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.en.id)
            sess["_fresh"] = True
        resp = self.client.post("/projects/bulk", data={
            "action": "false_p", "finding_ids": "[]", "select_all_matching": "1",
            "filter_qs": "cwe=352&category=code", "note": "bulk triage", "return_url": "/findings",
        })
        self.assertIn(resp.status_code, (302, 303))
        self.db.session.expire_all()
        changed = {f.id for f in self.db.session.query(NativeFinding).filter(
            NativeFinding.false_p.is_(True), NativeFinding.title != "csrf false positive")}
        self.assertEqual(changed, listed)

    # --- dark theme and labels --------------------------------------------------

    def test_no_light_only_badges_on_the_standards_pages(self):
        for path in ("/standards/owasp", "/standards/owasp?scope=dependency",
                     "/standards/owasp/2025/A01", "/standards/owasp/2025/A03?scope=dependency"):
            with self.subTest(path=path):
                html = self._page(self.en, path)
                # The page body only; base.html's activity drawer sits after </main>.
                main = html[html.index('<main'):html.index('</main>')]
                self.assertNotRegex(main, r'class="[^"]*\b(text-bg-light|bg-light|bg-light-subtle)\b')

    def test_detail_labels_are_translated(self):
        tr = self._page(self.tr, "/standards/owasp/2025/A01")
        self.assertIn("<span>Python / Flask örneği</span>", tr)
        self.assertIn("<span>10 kategori</span>", tr)
        en = self._page(self.en, "/standards/owasp/2025/A01")
        self.assertIn("<span>Python / Flask Example</span>", en)
        self.assertIn("<span>10 categories</span>", en)


if __name__ == "__main__":
    unittest.main()
