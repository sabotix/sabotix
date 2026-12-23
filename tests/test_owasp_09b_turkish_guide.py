"""OWASP-09b: the OWASP guide pages speak the reader's language; attack scenarios.

- The guide's prose (summary, impact, common weaknesses, prevention checklist, attack scenarios) is English in
  `services/standards_data.py`, marked for the catalog, and translated at render time.
- Code examples are never translated: the same bytes on a Turkish and an English page.
- Every 2025 category has two or three attack scenarios, each with its Turkish.
- The finding page's OWASP card shows the guide's own summary, not `n_taxonomy.description`.
- The page's count labels have a singular ("View 1 finding", not "View 1 Findings").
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

# Written out here, not read from the catalog, so the test fails if the page stops reaching the catalog at all.
A05_SUMMARY_TR = ("Dışarıdan gelen metin bir komuta, sorguya ya da sayfaya yapıştırılır; onu alan veritabanı, kabuk, "
                  "şablon motoru ya da tarayıcı bir kısmını talimat olarak yerine getirir.")
A05_SUMMARY_EN = ("Text supplied from outside is pasted into a command, a query or a page, and the database, shell, "
                  "template engine or browser that receives it obeys part of it as instructions.")


class Owasp09bTestCase(unittest.TestCase):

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
        # One app context serves both users; without this the second gets the first one's language (Babel caches
        # the locale on `g`).
        from flask_babel import refresh
        refresh()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200, path)
        return unescape(resp.get_data(as_text=True))

    def _shown(self, locale, item):
        """`localized_guide(item)` as a request in `locale` sees it."""
        from flask_babel import force_locale
        from services.standards_data import localized_guide
        with self.app.test_request_context("/"):
            with force_locale(locale):
                return localized_guide(item)

    @staticmethod
    def _prose(item):
        from services.standards_data import LOCALIZED_LIST_FIELDS, LOCALIZED_TEXT_FIELDS
        texts = [item[key] for key in LOCALIZED_TEXT_FIELDS]
        for key in LOCALIZED_LIST_FIELDS:
            texts.extend(item[key])
        return texts

    @staticmethod
    def _code_blocks(html):
        return re.findall(r"<pre[^>]*><code>(.*?)</code></pre>", html, re.S)

    # --- the guide page ------------------------------------------------------

    def test_guide_prose_is_in_the_readers_language(self):
        from services.standards_data import OWASP_TOP_10_2025
        item = OWASP_TOP_10_2025["A05"]
        tr_item = self._shown("tr", item)
        tr = self._page(self.tr, "/standards/owasp/2025/A05")
        en = self._page(self.en, "/standards/owasp/2025/A05")

        self.assertIn(A05_SUMMARY_TR, tr)
        self.assertNotIn(A05_SUMMARY_EN, tr)
        self.assertIn(A05_SUMMARY_EN, en)
        self.assertNotIn(A05_SUMMARY_TR, en)
        self.assertIn("Örnek saldırı senaryoları", tr)
        self.assertIn("Example Attack Scenarios", en)

        for english, turkish in zip(self._prose(item), self._prose(tr_item)):
            with self.subTest(text=english[:50]):
                self.assertIn(turkish, tr)
                self.assertNotIn(english, tr)
                self.assertIn(english, en)
                self.assertNotIn(turkish, en)

    def test_index_cards_show_the_translated_summary(self):
        tr = self._page(self.tr, "/standards/owasp")
        self.assertIn(A05_SUMMARY_TR, tr)
        self.assertNotIn(A05_SUMMARY_EN, tr)
        self.assertIn(A05_SUMMARY_EN, self._page(self.en, "/standards/owasp"))

    def test_every_2025_category_has_translated_attack_scenarios(self):
        from services.standards_data import OWASP_TOP_10_2025
        self.assertEqual(len(OWASP_TOP_10_2025), 10)
        for code, item in OWASP_TOP_10_2025.items():
            with self.subTest(code=code):
                scenarios = item.get("attack_scenarios") or []
                self.assertGreaterEqual(len(scenarios), 2)
                self.assertLessEqual(len(scenarios), 3)
                tr_item, en_item = self._shown("tr", item), self._shown("en", item)
                self.assertEqual(en_item["attack_scenarios"], scenarios)
                # Every piece of prose has its own Turkish, not the English fallback.
                for english, turkish in zip(self._prose(item), self._prose(tr_item)):
                    self.assertTrue(turkish.strip())
                    self.assertNotEqual(turkish, english)
                tr = self._page(self.tr, f"/standards/owasp/2025/{code}")
                shown = re.findall(r"<li data-attack-scenario>(.*?)</li>", tr, re.S)
                self.assertEqual(shown, tr_item["attack_scenarios"])

    def test_code_examples_are_never_translated(self):
        from services.standards_data import OWASP_TOP_10_2025
        for code, item in OWASP_TOP_10_2025.items():
            with self.subTest(code=code):
                tr_item = self._shown("tr", item)
                for key in ("vulnerable_code", "secure_code", "name", "tag", "related_cwes", "official_url"):
                    self.assertEqual(tr_item[key], item[key])
                tr = self._page(self.tr, f"/standards/owasp/2025/{code}")
                en = self._page(self.en, f"/standards/owasp/2025/{code}")
                self.assertEqual(self._code_blocks(tr), [item["vulnerable_code"], item["secure_code"]])
                self.assertEqual(self._code_blocks(tr), self._code_blocks(en))

    def test_the_catalog_dicts_stay_english(self):
        """Migrations seed n_taxonomy from these dicts; a Turkish request must not change them."""
        from services.standards_data import OWASP_TOP_10_2025
        before = OWASP_TOP_10_2025["A01"]["summary"]
        self._page(self.tr, "/standards/owasp/2025/A01")
        self.assertEqual(OWASP_TOP_10_2025["A01"]["summary"], before)
        self.assertIs(type(before), str)

    def test_count_labels_have_a_singular(self):
        self._finding("open redirect", cwe="601", tags=["OWASP-A01:2025"])
        en = self._page(self.en, "/standards/owasp/2025/A01")
        self.assertIn("<span>View 1 finding</span>", en)
        self.assertIn("1 active finding in ", en)
        self.assertNotIn("1 Findings", en)
        self.assertNotIn("1 findings", en)
        tr = self._page(self.tr, "/standards/owasp/2025/A01")
        self.assertIn("<span>1 bulguyu görüntüle</span>", tr)

    # --- the finding page ----------------------------------------------------

    def test_finding_card_shows_the_guides_summary_not_the_table_copy(self):
        from models.native import NativeTaxonomy
        from services.standards_data import OWASP_TOP_10_2025
        from services.taxonomy_service import TaxonomyService
        row = NativeTaxonomy.query.filter_by(standard="OWASP", version="2025", code="A01").one()
        row.description = "A stale copy of the summary in the table."
        self.db.session.commit()
        TaxonomyService.invalidate_cache()
        fid = self._finding("open redirect", cwe="601", tags=["OWASP-A01:2025"])

        english = OWASP_TOP_10_2025["A01"]["summary"]
        turkish = self._shown("tr", OWASP_TOP_10_2025["A01"])["summary"]
        for user, expected in ((self.tr, turkish), (self.en, english)):
            with self.subTest(locale=user.locale):
                html = self._page(user, f"/finding/{fid}")
                shown = re.findall(r"<div[^>]*data-owasp-summary>(.*?)</div>", html, re.S)
                self.assertEqual(shown, [expected])
                self.assertNotIn("A stale copy of the summary", html)
                # The card and the guide page say the same thing.
                self.assertIn(expected, self._page(user, "/standards/owasp/2025/A01"))


if __name__ == "__main__":
    unittest.main()
