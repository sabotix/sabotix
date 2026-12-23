"""OWASP licence note: the standards pages credit OWASP and state the CC BY-SA 4.0 terms.

- The index and every category page end with a licence footer: the edition the category names and ids come from
  (link to owasp.org), the CC BY-SA 4.0 deed link, and the line that the descriptions and attack scenarios are ours.
- The licence name is not translated; the sentences around it are.
- The finding page's OWASP card carries a one-line credit for the category name only where it shows the summary.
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

DEED = "https://creativecommons.org/licenses/by-sa/4.0/"

# Written out, not read from the catalog, so the test fails if the footer stops reaching it.
FOOTER_EN = [
    "Category names and identifiers are from",
    "The OWASP Top 10 and the OWASP API Security Top 10 are licensed under",
    "The descriptions and attack scenarios on this page were written for this application and are our own.",
]
FOOTER_TR = [
    "Kategori adları ve kimlikleri",
    "kaynağındandır, © OWASP Foundation.",
    "OWASP Top 10 ve OWASP API Security Top 10,",
    "lisansı altında yayımlanmıştır.",
    "Bu sayfadaki açıklamalar ve saldırı senaryoları bu uygulama için yazılmıştır ve bize aittir.",
]


class OwaspLicenceNoteTestCase(unittest.TestCase):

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

    def _finding(self, title, cwe=None, tags=None):
        from models.native import NativeFinding
        from models.dashboard import FindingClassification
        f = NativeFinding(test_id=self.test_obj.id, title=title, severity="High", cwe=cwe, active=True,
                          file_path="app/views.py", line=3, date=date.today(), tags=tags or [])
        self.db.session.add(f); self.db.session.flush()
        self.db.session.add(FindingClassification(finding_id=f.id, source_type="sast"))
        self.db.session.commit()
        return f.id

    def _page(self, user, path):
        from flask_babel import refresh
        refresh()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200, path)
        return unescape(resp.get_data(as_text=True))

    @staticmethod
    def _footer(html):
        found = re.search(r'<footer[^>]*data-owasp-licence>(.*?)</footer>', html, re.S)
        return found.group(1) if found else None

    @staticmethod
    def _text(fragment):
        return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", fragment)).strip()

    # --- the standards pages -------------------------------------------------

    def test_index_and_detail_carry_the_footer_in_both_languages(self):
        for path in ("/standards/owasp", "/standards/owasp/2025/A01"):
            en = self._footer(self._page(self.en, path))
            tr = self._footer(self._page(self.tr, path))
            for fragment, wanted in ((en, FOOTER_EN), (tr, FOOTER_TR)):
                self.assertIsNotNone(fragment, path)
                text = self._text(fragment)
                for sentence in wanted:
                    with self.subTest(path=path, sentence=sentence[:40]):
                        self.assertIn(sentence, text)
            # Each language shows its own sentences only.
            for sentence in FOOTER_TR:
                self.assertNotIn(sentence, self._text(en))
            for sentence in FOOTER_EN:
                self.assertNotIn(sentence, self._text(tr))

    def test_footer_names_the_edition_and_the_licence_untranslated(self):
        for user in (self.en, self.tr):
            for path in ("/standards/owasp", "/standards/owasp/2025/A01"):
                text = self._text(self._footer(self._page(user, path)))
                self.assertIn("OWASP Top 10:2025", text)
                self.assertIn("CC BY-SA 4.0", text)
                self.assertIn("© OWASP Foundation", text)

    def test_footer_links_go_to_owasp_org_and_the_licence_deed(self):
        for user in (self.en, self.tr):
            for path in ("/standards/owasp", "/standards/owasp/2025/A01"):
                footer = self._footer(self._page(user, path))
                source = re.search(r'<a href="([^"]+)"[^>]*data-owasp-licence-source>([^<]*)</a>', footer)
                deed = re.search(r'<a href="([^"]+)"[^>]*data-owasp-licence-deed>([^<]*)</a>', footer)
                self.assertEqual(source.group(1), "https://owasp.org/Top10/2025/")
                self.assertEqual(source.group(2), "OWASP Top 10:2025")
                self.assertEqual(deed.group(1), DEED)
                self.assertEqual(deed.group(2), "CC BY-SA 4.0")
                for link in (source.group(0), deed.group(0)):
                    self.assertIn('rel="noopener noreferrer"', link)
                    self.assertIn('target="_blank"', link)

    def test_footer_for_an_api_category_names_the_api_security_edition(self):
        footer = self._footer(self._page(self.en, "/standards/owasp/2023/API1"))
        source = re.search(r'<a href="([^"]+)"[^>]*data-owasp-licence-source>([^<]*)</a>', footer)
        self.assertEqual(source.group(2), "OWASP API Security Top 10:2023")
        self.assertTrue(source.group(1).startswith("https://owasp.org/API-Security/"))

    # --- the finding card ----------------------------------------------------

    def test_finding_card_credits_the_source_where_the_summary_is_shown(self):
        fid = self._finding("open redirect", cwe="601", tags=["OWASP-A01:2025"])
        en = self._page(self.en, f"/finding/{fid}")
        tr = self._page(self.tr, f"/finding/{fid}")
        for html, expected in ((en, "Category name: OWASP Top 10 (CC BY-SA 4.0)"), (tr, "Kategori adı: OWASP Top 10 (CC BY-SA 4.0)")):
            line = re.findall(r"<div[^>]*data-owasp-summary-source>(.*?)</div>", html, re.S)
            self.assertEqual(len(line), 1)
            self.assertEqual(self._text(line[0]), expected)
            self.assertIn(f'href="{DEED}"', line[0])
            self.assertIn('href="/standards/owasp/2025/A01#owasp-licence"', line[0])
            # The card still sends nobody to owasp.org.
            self.assertNotIn("owasp.org", html)
            self.assertEqual(len(re.findall(r"data-owasp-summary>", html)), 1)

    def test_finding_card_has_no_source_line_without_a_summary(self):
        from models.native import NativeTaxonomy
        from services.taxonomy_service import TaxonomyService
        # No guide summary and an empty table copy: the card has no summary to credit.
        row = NativeTaxonomy.query.filter_by(standard="OWASP", version="2025", code="A01").one()
        row.description = ""
        self.db.session.commit()
        TaxonomyService.invalidate_cache()
        original = self.app.jinja_env.globals["owasp_summary"]
        self.app.jinja_env.globals["owasp_summary"] = lambda version, code: None
        try:
            fid = self._finding("open redirect", cwe="601", tags=["OWASP-A01:2025"])
            html = self._page(self.en, f"/finding/{fid}")
        finally:
            self.app.jinja_env.globals["owasp_summary"] = original
        self.assertIn("data-owasp-guide-link", html)
        self.assertNotIn("data-owasp-summary>", html)
        self.assertNotIn("data-owasp-summary-source", html)

    def test_finding_without_an_owasp_tag_has_no_source_line(self):
        fid = self._finding("plain finding", cwe="79", tags=[])
        html = self._page(self.en, f"/finding/{fid}")
        self.assertNotIn("data-owasp-summary-source", html)


if __name__ == "__main__":
    unittest.main()
