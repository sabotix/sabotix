"""Tests for TaxonomyService and dynamic taxonomy resolution."""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


from models import db
from models.native import NativeTaxonomy
from services.taxonomy_service import TaxonomyService

from tests import pg_support


class TestTaxonomyService(unittest.TestCase):
    """Builds its own migrated database, like the other suites.

    Importing the module-level `app` instead bound these tests to whatever
    DATABASE_URL happened to be set when app.py was first imported, which in a
    full-suite run was a database an unrelated module had set up and which had
    no n_taxonomy table. The tests passed alone and failed together.
    """

    def setUp(self):

        pg_support.reset_schema()
        os.environ["REDIS_URL"] = ""
        os.environ["CACHE_REDIS_URL"] = ""
        os.environ["VALKEY_URL"] = ""

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app_context = self.app.app_context()
        self.app_context.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        TaxonomyService.invalidate_cache()

    def tearDown(self):
        TaxonomyService.invalidate_cache()
        self.app_context.pop()

    def test_taxonomy_resolution_owasp_2025(self):
        tax = TaxonomyService.resolve("OWASP-A01:2025")
        self.assertIsNotNone(tax)
        self.assertEqual(tax["code"], "A01")
        self.assertEqual(tax["version"], "2025")
        self.assertEqual(tax["name"], "Broken Access Control")
        self.assertTrue(len(tax["description"]) > 0)
        self.assertTrue(tax["url"].startswith("http"))

    def test_taxonomy_resolution_owasp_api_2023(self):
        tax = TaxonomyService.resolve("OWASP-API1:2023")
        self.assertIsNotNone(tax)
        self.assertEqual(tax["code"], "API1")
        self.assertEqual(tax["version"], "2023")
        self.assertEqual(tax["name"], "Broken Object Level Authorization")
        self.assertTrue(tax["url"].startswith("http"))

    def test_taxonomy_resolution_owasp_fallback(self):
        # Bare category code 'A02' resolves to 2025 by priority
        tax = TaxonomyService.resolve("A02")
        self.assertIsNotNone(tax)
        self.assertEqual(tax["code"], "A02")

    def test_unknown_owasp_edition_does_not_borrow_another(self):
        """The categories are renumbered between editions.

        2017's A01 is Injection where 2021's and 2025's A01 is Broken Access
        Control; 2017's A07 is XSS where 2025's A07 is Authentication Failures.
        Semgrep emits OWASP-A01:2017 and OWASP-A07:2017 freely, so substituting
        a different year does not degrade the answer, it labels the finding
        with a different vulnerability class.
        """
        self.assertIsNone(TaxonomyService.resolve("OWASP-A01:2017"))
        self.assertIsNone(TaxonomyService.resolve("OWASP-A07:2017"))
        # A stated edition we DO have still resolves, to that edition.
        self.assertEqual(TaxonomyService.resolve("OWASP-A01:2021")["version"], "2021")
        self.assertEqual(TaxonomyService.resolve("OWASP-A01:2025")["version"], "2025")

    def test_owasp_2025_categories_match_the_published_list(self):
        """Regression: A03 shipped as "Software Supply Chain Failures /
        Injection" (Injection is A05) and A10 as SSRF, which was folded into
        A01 for 2025."""
        self.assertEqual(TaxonomyService.resolve("OWASP-A03:2025")["name"],
                         "Software Supply Chain Failures")
        self.assertEqual(TaxonomyService.resolve("OWASP-A10:2025")["name"],
                         "Mishandling of Exceptional Conditions")
        self.assertEqual(TaxonomyService.resolve("OWASP-A05:2025")["name"], "Injection")
        # SSRF keeps its own slot in the 2021 edition.
        self.assertEqual(TaxonomyService.resolve("OWASP-A10:2021")["name"],
                         "Server-Side Request Forgery (SSRF)")

    def test_a_failed_load_is_not_cached_as_no_taxonomy(self):
        """Caching the empty result turned one transient DB error into a
        process that renders every finding without its OWASP category until it
        is restarted."""
        TaxonomyService.invalidate_cache()
        with patch.object(NativeTaxonomy, 'query') as q:
            q.all.side_effect = RuntimeError("connection reset")
            self.assertIsNone(TaxonomyService.resolve("OWASP-A01:2025"))
        # The next call must try again rather than serve the empty result.
        self.assertIsNotNone(TaxonomyService.resolve("OWASP-A01:2025"))

    def test_taxonomy_resolution_cwe(self):
        tax = TaxonomyService.resolve("CWE-79")
        if tax:  # Seeded CWE-79
            self.assertEqual(tax["code"], "79")
            self.assertEqual(tax["standard"], "CWE")

    def test_taxonomy_cache_invalidation(self):
        # Force initial load
        _ = TaxonomyService.resolve("OWASP-A01:2025")
        self.assertIsNotNone(TaxonomyService._cache)

        # Invalidate
        TaxonomyService.invalidate_cache()
        self.assertIsNone(TaxonomyService._cache)

        # Reload
        reloaded = TaxonomyService.resolve("OWASP-A01:2025")
        self.assertIsNotNone(reloaded)
        self.assertIsNotNone(TaxonomyService._cache)

    def test_owasp_catalog_and_guide(self):
        cat_2025 = TaxonomyService.get_owasp_catalog("2025")
        self.assertEqual(len(cat_2025), 10)
        self.assertIn("A01", cat_2025)
        self.assertEqual(cat_2025["A01"]["name"], "Broken Access Control")

        cat_2021 = TaxonomyService.get_owasp_catalog("2021")
        self.assertEqual(len(cat_2021), 10)
        self.assertIn("A06", cat_2021)
        self.assertEqual(cat_2021["A06"]["name"], "Vulnerable and Outdated Components")

        guide = TaxonomyService.get_guide("OWASP", "2025", "A01")
        self.assertIsNotNone(guide)
        self.assertEqual(guide["code"], "A01")
        self.assertTrue(len(guide["vulnerable_code"]) > 0)
        self.assertTrue(len(guide["secure_code"]) > 0)
        self.assertTrue(len(guide["prevention_checklist"]) > 0)
        self.assertTrue(len(guide["related_cwes"]) > 0)

    def test_standards_routes(self):
        from models.dashboard import User
        user = User.query.first()
        if not user:
            user = User("test-standards-user", "Test User", "test-standards@example.com")
            user.role = "admin"
            db.session.add(user)
            db.session.commit()

        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

        # Test index
        r_index = client.get('/standards')
        self.assertEqual(r_index.status_code, 200)
        self.assertIn(b"OWASP Top 10 Security Standards", r_index.data)

        # Test detail
        r_detail = client.get('/standards/owasp/2025/A01')
        self.assertEqual(r_detail.status_code, 200)
        self.assertIn(b"Broken Access Control", r_detail.data)
        self.assertIn(b"Code Patterns &amp; Remediation", r_detail.data)

        # Test redirect
        r_redir = client.get('/standards/OWASP-A01:2025')
        self.assertEqual(r_redir.status_code, 302)
        self.assertTrue(r_redir.headers['Location'].endswith('/standards/owasp/2025/A01'))

    def test_cwe_to_owasp_helpers(self):
        from services.standards_data import get_owasp_tags_for_cwe, get_cwes_for_category
        tags_79 = get_owasp_tags_for_cwe(79)
        self.assertIn("OWASP-A05:2025", tags_79)
        self.assertIn("OWASP-A03:2021", tags_79)

        tags_22 = get_owasp_tags_for_cwe("CWE-22")
        self.assertIn("OWASP-A01:2025", tags_22)
        self.assertIn("OWASP-A01:2021", tags_22)

        cwes_a01 = get_cwes_for_category("2025", "A01")
        self.assertIn(22, cwes_a01)
        self.assertIn(639, cwes_a01)

    def test_migration_106_and_standards_finding_counts(self):
        from models.native import (
            NativeProduct, NativeProject, NativeEnvironment,
            NativeScanTool, NativeTest, NativeFinding
        )
        pt = NativeProduct(name="Standards Test Prod")
        db.session.add(pt)
        db.session.flush()

        proj = NativeProject(name="standards-proj", prod_type_id=pt.id)
        db.session.add(proj)
        db.session.flush()

        env = NativeEnvironment(name="dev", product_id=proj.id)
        db.session.add(env)
        db.session.flush()

        tool = NativeScanTool(name="Fortify SAST")
        db.session.add(tool)
        db.session.flush()

        from datetime import date
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        db.session.add(test)
        db.session.flush()

        f1 = NativeFinding(
            test_id=test.id, title="XSS in script", severity="High",
            active=True, false_p=False, duplicate=False, out_of_scope=False,
            risk_accepted=False, mitigated=None,
            cwe="79", tags=["fortify", "sast"]
        )
        f2 = NativeFinding(
            test_id=test.id, title="Hardcoded pass", severity="Medium",
            active=True, false_p=False, duplicate=False, out_of_scope=False,
            risk_accepted=False, mitigated=None,
            cwe="259", tags=["fortify", "sast"]
        )
        f3 = NativeFinding(
            test_id=test.id, title="Path traversal in file access", severity="High",
            active=True, false_p=False, duplicate=False, out_of_scope=False,
            risk_accepted=False, mitigated=None,
            cwe="CWE-22", tags=["fortify", "sast"]
        )
        db.session.add_all([f1, f2, f3])
        db.session.commit()

        # Run Migration 106
        from services.migration_service import _migrate_106_backfill_owasp_tags_from_cwe
        _migrate_106_backfill_owasp_tags_from_cwe(self.app)

        db.session.refresh(f1)
        db.session.refresh(f2)
        db.session.refresh(f3)

        self.assertIn("OWASP-A05:2025", f1.tags)
        self.assertIn("OWASP-A03:2021", f1.tags)
        self.assertIn("OWASP-A04:2025", f2.tags)
        self.assertIn("OWASP-A02:2021", f2.tags)
        self.assertIn("OWASP-A01:2025", f3.tags)
        self.assertIn("OWASP-A01:2021", f3.tags)

        # Test standards route counts
        from routes.standards import _get_active_finding_count_for_category
        a05_count = _get_active_finding_count_for_category({"code": "A05", "version": "2025", "tag": "OWASP-A05:2025"})
        self.assertGreaterEqual(a05_count, 1)

        a04_count = _get_active_finding_count_for_category({"code": "A04", "version": "2025", "tag": "OWASP-A04:2025"})
        self.assertGreaterEqual(a04_count, 1)

        a01_count = _get_active_finding_count_for_category({"code": "A01", "version": "2025", "tag": "OWASP-A01:2025"})
        self.assertGreaterEqual(a01_count, 1)


if __name__ == "__main__":
    unittest.main()


