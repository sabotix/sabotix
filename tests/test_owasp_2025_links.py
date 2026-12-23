"""OWASP Top 10:2025 links point at the 2025 pages, and the claim badges are translated.

- standards_data: every 2025 entry's official_url is its own 2025 page; the 2021
  entries keep their 2021 pages (no network: the URL shape is checked).
- Migration 143 moves the n_taxonomy rows that 104 filled with 2021 pages, and
  only those; a second run changes nothing.
- The finding page's OWASP link (our guide page since OWASP-09a, which cites the
  2025 page) and the claim badge (Verified / Category conflict / Scanner claim)
  under `tr` and `en`.
"""
import os
import sys
import unittest
from datetime import date
from html import unescape

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class TestCatalogueUrls(unittest.TestCase):

    def test_every_2025_entry_links_to_its_2025_page(self):
        from services.standards_data import OWASP_TOP_10_2025
        self.assertEqual(sorted(OWASP_TOP_10_2025), [f"A{n:02d}" for n in range(1, 11)])
        for code, item in OWASP_TOP_10_2025.items():
            with self.subTest(code=code):
                self.assertEqual(item["code"], code)
                self.assertTrue(item["official_url"].startswith(f"https://owasp.org/Top10/2025/{code}_2025-"),
                                item["official_url"])

    def test_2021_entries_keep_their_2021_pages(self):
        # A01:2021 is built from the 2025 A01 entry; it must not inherit the 2025 page.
        from services.standards_data import OWASP_TOP_10_2021
        for code, item in OWASP_TOP_10_2021.items():
            with self.subTest(code=code):
                self.assertEqual(item["version"], "2021")
                self.assertTrue(item["official_url"].startswith(f"https://owasp.org/Top10/{code}_2021-"),
                                item["official_url"])

    def test_migration_replaces_only_2021_pages_with_the_catalogue_value(self):
        from services.migration_service import _OWASP_2025_ROWS_WITH_2021_URLS as OLD
        from services.standards_data import OWASP_TOP_10_2025
        self.assertEqual(len(OLD), 8)
        self.assertNotIn("A03", OLD)
        self.assertNotIn("A10", OLD)
        for code, url in OLD.items():
            with self.subTest(code=code):
                self.assertRegex(url, r"^https://owasp\.org/Top10/A\d\d_2021-")
                self.assertNotEqual(url, OWASP_TOP_10_2025[code]["official_url"])


class TestOwasp2025LinksOnTheFindingPage(unittest.TestCase):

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

    def _row(self, version, code):
        from models.native import NativeTaxonomy
        return NativeTaxonomy.query.filter_by(standard="OWASP", version=version, code=code).one()

    def _finding(self, cwe, tag):
        from models.native import NativeFinding
        from models.dashboard import FindingClassification
        f = NativeFinding(test_id=self.test_obj.id, title=f"CWE-{cwe} finding", severity="High",
                          cwe=cwe, file_path="app/views.py", line=12, date=date.today(),
                          tags=[tag], active=True)
        self.db.session.add(f); self.db.session.flush()
        self.db.session.add(FindingClassification(finding_id=f.id, source_type="sast"))
        self.db.session.commit()
        return f.id

    def _page(self, user, finding_id):
        return self._get(user, f"/finding/{finding_id}")

    def _get(self, user, path):
        # The app context pushed in setUp keeps Babel's locale in `g`; without
        # this the second user gets the first one's language.
        from flask_babel import refresh
        refresh()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200)
        return unescape(resp.data.decode())

    # --- n_taxonomy ---------------------------------------------------------

    def test_a_fresh_install_stores_the_2025_pages(self):
        from services.standards_data import OWASP_TOP_10_2025, OWASP_TOP_10_2021
        for code, item in OWASP_TOP_10_2025.items():
            self.assertEqual(self._row("2025", code).reference_url, item["official_url"])
        for code, item in OWASP_TOP_10_2021.items():
            self.assertEqual(self._row("2021", code).reference_url, item["official_url"])

    def test_migration_143_moves_only_the_rows_104_left_on_2021_pages(self):
        from services.migration_service import _migrate_143_owasp_2025_official_urls, \
            _OWASP_2025_ROWS_WITH_2021_URLS as OLD
        from services.standards_data import OWASP_TOP_10_2025
        # What 104 left on an existing instance, plus one URL set some other way.
        for code in ("A01", "A05", "A09"):
            self._row("2025", code).reference_url = OLD[code]
        self._row("2025", "A02").reference_url = "https://example.test/owasp-a02"
        self.db.session.commit()
        a01_2021 = self._row("2021", "A01").reference_url

        _migrate_143_owasp_2025_official_urls(self.app)
        self.db.session.expire_all()
        for code in ("A01", "A05", "A09"):
            self.assertEqual(self._row("2025", code).reference_url, OWASP_TOP_10_2025[code]["official_url"])
        self.assertEqual(self._row("2025", "A02").reference_url, "https://example.test/owasp-a02")
        self.assertEqual(self._row("2021", "A01").reference_url, a01_2021)
        self.assertIn("A01_2021-", a01_2021)

        before = {(r.version, r.code): r.reference_url for r in self._all_owasp()}
        _migrate_143_owasp_2025_official_urls(self.app)
        self.db.session.expire_all()
        self.assertEqual({(r.version, r.code): r.reference_url for r in self._all_owasp()}, before)

    def _all_owasp(self):
        from models.native import NativeTaxonomy
        return NativeTaxonomy.query.filter_by(standard="OWASP").all()

    # --- finding page --------------------------------------------------------

    def test_owasp_link_leads_to_the_2025_page(self):
        from services.migration_service import _migrate_143_owasp_2025_official_urls, \
            _OWASP_2025_ROWS_WITH_2021_URLS as OLD
        # An instance that ran 104 before this fix, then 143.
        self._row("2025", "A01").reference_url = OLD["A01"]
        self.db.session.commit()
        _migrate_143_owasp_2025_official_urls(self.app)

        fid = self._finding("352", "OWASP-A01:2025")
        for user in (self.tr, self.en):
            html = self._page(user, fid)
            # OWASP-09a: the card links to our guide page, never to owasp.org.
            self.assertIn('href="/standards/owasp/2025/A01"', html)
            self.assertNotIn("A01_2021-", html)
            guide = self._get(user, "/standards/owasp/2025/A01")
            self.assertIn('href="https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/"', guide)
            self.assertNotIn("A01_2021-", guide)

    def test_claim_badges_follow_the_user_language(self):
        cases = [
            ("352", "OWASP-A01:2025", "Doğrulandı", "Verified",
             "CWE-352 için resmî OWASP eşlemesiyle doğrulandı.",
             "Confirmed by the official OWASP mapping for CWE-352."),
            ("1173", "OWASP-A02:2025", "Kategori çakışması", "Category conflict",
             "Tarayıcı A02 diyor; CWE-1173 için resmî eşleme farklı bir kategoriyi gösteriyor.",
             "The scanner claims A02; the official mapping for CWE-1173 points to a different category."),
            ("134", "OWASP-A01:2025", "Tarayıcı iddiası", "Scanner claim",
             "CWE-134 resmî OWASP Top 10 eşlemesinde yok; kategori tarayıcının kendi sınıflandırması.",
             "CWE-134 is not in the official OWASP Top 10 mapping; the category is the scanner's own classification."),
        ]
        for cwe, tag, tr_label, en_label, tr_tip, en_tip in cases:
            with self.subTest(cwe=cwe):
                fid = self._finding(cwe, tag)
                tr, en = self._page(self.tr, fid), self._page(self.en, fid)
                self.assertIn(f">{tr_label}</span>", tr)
                self.assertIn(f'title="{tr_tip}"', tr)
                self.assertNotIn(f">{en_label}</span>", tr)
                self.assertIn(f">{en_label}</span>", en)
                self.assertIn(f'title="{en_tip}"', en)

    def test_claim_status_stays_raw_under_tr(self):
        from flask_babel import force_locale
        from services.taxonomy_service import TaxonomyService
        with self.app.test_request_context(), force_locale("tr"):
            self.assertEqual(TaxonomyService.verify_claim("352", "OWASP-A01:2025")["status"], "verified")
            self.assertEqual(TaxonomyService.verify_claim("1173", "OWASP-A02:2025")["status"], "conflict")
            self.assertEqual(TaxonomyService.verify_claim(None, "OWASP-A01:2025")["label"], "Tarayıcı iddiası")


if __name__ == "__main__":
    unittest.main()
