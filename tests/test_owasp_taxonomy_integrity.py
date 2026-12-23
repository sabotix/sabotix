"""
OWASP Taxonomy Integrity Board — Comprehensive Test Suite (OWASP-02 to OWASP-05)

Tests:
- OWASP-02: Import-time curated tagging from CWE, idempotent reimport, standards listing
- OWASP-03: Edition equivalence and expanded card deduplication by canonical concept
- OWASP-04: Unsupported 2017 tag exclusion in parser, query isolation in /standards
- OWASP-05: Category claim verification (verified, unverified/scanner claim, conflict)
- Migrations 117 & 118: Purge unsupported tags and backfill curated tags
"""
import io
import os
import sys
import unittest
from datetime import date
from html import unescape

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class OwaspTaxonomyIntegrityTestCase(unittest.TestCase):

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
        self.db = _db

        from models.native import (
            NativeAppUser, NativeProduct, NativeProject, NativeEngagement,
            NativeEnvironment, NativeScanTool, NativeTest, NativeFinding,
            NativePrioritizationEngine,
        )

        self.admin = User(id="admin", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        self.db.session.add(self.admin)
        self.db.session.flush()
        self.db.session.add(NativeAppUser(email="admin@test.com", first_name="Admin", last_name="", username="admin"))
        self.db.session.commit()

        pt = NativeProduct(name="Type A")
        self.db.session.add(pt); self.db.session.flush()
        self.prod = NativeProject(name="Prod A", prod_type_id=pt.id)
        self.db.session.add(self.prod); self.db.session.flush()
        proj = NativeEngagement(name="Proj A", product_id=self.prod.id)
        self.db.session.add(proj); self.db.session.flush()
        self.env = NativeEnvironment(name="prod", project_id=proj.id, product_id=self.prod.id)
        self.db.session.add(self.env); self.db.session.flush()
        self.tool = NativeScanTool(name="Semgrep")
        self.db.session.add(self.tool); self.db.session.flush()
        self.test_obj = NativeTest(environment_id=self.env.id, scan_tool_id=self.tool.id, scan_date=date.today())
        self.db.session.add(self.test_obj); self.db.session.flush()

        self.db.session.query(NativePrioritizationEngine).update({NativePrioritizationEngine.is_default: False})
        self.engine = NativePrioritizationEngine(name="Test Engine", is_default=True, weights={
            'severity': 25, 'exploitability': 20, 'criticality': 12, 'data_classification': 10,
            'compliance': 8, 'environment': 2, 'has_auth': 5, 'external_audience': 3, 'internet_accessible': 15,
        })
        self.db.session.add(self.engine)
        self.db.session.commit()

    def tearDown(self):
        from services.taxonomy_service import TaxonomyService
        TaxonomyService.invalidate_cache()
        self.db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    # -------------------------------------------------------------------------
    # OWASP-02: Import-time tagging
    # -------------------------------------------------------------------------
    def test_import_time_curated_tagging_and_idempotence(self):
        from services.import_service import ImportService
        from models.native import NativeFinding

        svc = ImportService(self.db.session)

        # SARIF JSON with Semgrep finding carrying CWE-352 (CSRF) without scanner OWASP tags
        sarif_payload = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "semgrep",
                        "rules": [{
                            "id": "rules.csrf",
                            "properties": {
                                "cwe": ["CWE-352: Cross-Site Request Forgery"],
                                "precision": "high",
                                "tags": ["security"]
                            },
                            "shortDescription": {"text": "Missing CSRF token"}
                        }]
                    }
                },
                "results": [{
                    "ruleId": "rules.csrf",
                    "level": "warning",
                    "message": {"text": "Missing CSRF protection"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "src/app.py"},
                            "region": {"startLine": 42}
                        }
                    }]
                }]
            }]
        }
        import json
        raw = json.dumps(sarif_payload).encode("utf-8")

        # 1. First import
        res = svc.import_scan(
            product_name=self.prod.name,
            project_name=self.prod.name,
            environment_name=self.env.name,
            scan_type="Semgrep",
            file_obj=io.BytesIO(raw),
            filename="semgrep.sarif",
            test_title="Semgrep Scan 1"
        )
        self.assertIsNotNone(res)

        f = self.db.session.query(NativeFinding).filter_by(cwe="352").first()
        self.assertIsNotNone(f)
        # Verify curated tags were added: CWE-352 maps to A01 in 2025 and 2021
        self.assertIn("OWASP-A01:2025", f.tags)
        self.assertIn("OWASP-A01:2021", f.tags)
        self.assertIn("semgrep", f.tags)

        tag_count_before = len(f.tags)

        # 2. Reimport of the exact same report must be idempotent
        res2 = svc.import_scan(
            product_name=self.prod.name,
            project_name=self.prod.name,
            environment_name=self.env.name,
            scan_type="Semgrep",
            file_obj=io.BytesIO(raw),
            filename="semgrep.sarif",
            test_title="Semgrep Scan 2"
        )
        self.db.session.refresh(f)
        self.assertEqual(len(f.tags), tag_count_before)

    def test_standards_page_includes_curated_tagged_finding(self):
        from models.native import NativeFinding
        from models.dashboard import FindingClassification
        f = NativeFinding(
            test_id=self.test_obj.id, title="CSRF Flaw", severity="High",
            cwe="352", file_path="routes/auth.py", line=15,
            date=date.today(), tags=["OWASP-A01:2025", "OWASP-A01:2021"],
            active=True
        )
        self.db.session.add(f)
        self.db.session.flush()
        self.db.session.add(FindingClassification(finding_id=f.id, source_type='sast'))
        self.db.session.commit()

        self._login()
        resp = self.client.get("/standards/owasp/2025/A01")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode()
        self.assertIn("CSRF Flaw", html)

    # -------------------------------------------------------------------------
    # OWASP-03: Edition Equivalence and Card Merging
    # -------------------------------------------------------------------------
    def test_canonical_card_merging_single_card_for_equivalent_editions(self):
        """A finding with A02:2025 and A05:2021 (both Security Misconfiguration)
        must render a SINGLE card for the 2025 category, showing the 2021 reference."""
        from models.native import NativeFinding
        from models.dashboard import FindingClassification
        f = NativeFinding(
            test_id=self.test_obj.id, title="Insecure cookie flags", severity="Medium",
            cwe="16", file_path="config/session.py", line=10,
            date=date.today(), tags=["OWASP-A02:2025", "OWASP-A05:2021"],
            active=True
        )
        self.db.session.add(f)
        self.db.session.flush()
        self.db.session.add(FindingClassification(finding_id=f.id, source_type='sast'))
        self.db.session.commit()

        self._login()
        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode()
        # Assert on the rendered text (entities decoded), not the escaped source,
        # so the template is never
        # tempted into a `| safe` just to satisfy a string match.
        text = unescape(html)

        # The badge row shows the 2025 code (OWASP-07: 2021 is a note, not a badge)
        self.assertIn("A02:2025", html)

        # The expanded card should display 2025 Security Misconfiguration with historical note
        self.assertIn("A02: Security Misconfiguration", text)
        self.assertIn("2021: A05", text)

        # It must NOT produce a second distinct card header for A05
        self.assertEqual(html.count("Security Guide"), 1)

    def test_distinct_categories_render_separate_cards(self):
        """Findings with genuinely distinct categories (e.g. A01 and A02) must render separate cards."""
        from models.native import NativeFinding
        from models.dashboard import FindingClassification
        f = NativeFinding(
            test_id=self.test_obj.id, title="Multi flaw", severity="High",
            cwe="284", file_path="src/multi.py", line=10,
            date=date.today(), tags=["OWASP-A01:2025", "OWASP-A02:2025"],
            active=True
        )
        self.db.session.add(f)
        self.db.session.flush()
        self.db.session.add(FindingClassification(finding_id=f.id, source_type='sast'))
        self.db.session.commit()

        self._login()
        resp = self.client.get(f"/finding/{f.id}")
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200)
        self.assertIn("A01: Broken Access Control", html)
        self.assertIn("A02: Security Misconfiguration", html)
        self.assertEqual(html.count("Security Guide"), 2)

    # -------------------------------------------------------------------------
    # OWASP-04: 2017 Tag Exclusion
    # -------------------------------------------------------------------------
    def test_sarif_parser_drops_unsupported_2017_tags(self):
        from services.parsers.sarif import SARIFParser
        import json

        sarif_data = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "semgrep",
                        "rules": [{
                            "id": "rules.sqli",
                            "properties": {
                                "tags": [
                                    "OWASP-A01:2017",
                                    "OWASP-A03:2021",
                                    "OWASP-A05:2025"
                                ]
                            }
                        }]
                    }
                },
                "results": [{
                    "ruleId": "rules.sqli",
                    "message": {"text": "SQL injection"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "db.py"},
                            "region": {"startLine": 10}
                        }
                    }]
                }]
            }]
        }
        parser = SARIFParser()
        res = parser.parse_report(io.BytesIO(json.dumps(sarif_data).encode("utf-8")), "test.sarif")
        self.assertEqual(len(res.findings), 1)
        finding_tags = res.findings[0].tags
        # 2017 tag must be omitted
        self.assertNotIn("OWASP-A01:2017", finding_tags)
        # Supported editions 2021 and 2025 must be retained
        self.assertIn("OWASP-A03:2021", finding_tags)
        self.assertIn("OWASP-A05:2025", finding_tags)

    def test_standards_2025_does_not_match_2017_tag(self):
        from models.native import NativeFinding
        from models.dashboard import FindingClassification
        f = NativeFinding(
            test_id=self.test_obj.id, title="Old SQLi finding", severity="Critical",
            cwe="89", file_path="db/query.py", line=5,
            date=date.today(), tags=["OWASP-A01:2017"],
            active=True
        )
        self.db.session.add(f)
        self.db.session.flush()
        self.db.session.add(FindingClassification(finding_id=f.id, source_type='sast'))
        self.db.session.commit()

        self._login()
        # A01:2025 is Broken Access Control. It should NOT count/list the 2017 Injection tag.
        resp = self.client.get("/standards/owasp/2025/A01")
        html = resp.data.decode()
        self.assertNotIn("Old SQLi finding", html)

    # -------------------------------------------------------------------------
    # OWASP-05: Category Claim Verification
    # -------------------------------------------------------------------------
    def test_claim_verification_verified_scanner_and_conflict(self):
        from services.taxonomy_service import TaxonomyService

        # 1. Verified: CWE-352 (CSRF) maps to A01
        v1 = TaxonomyService.verify_claim("352", "OWASP-A01:2025")
        self.assertEqual(v1["status"], "verified")
        self.assertEqual(v1["label"], "Verified")

        # 2. Unverified: CWE-134 format string is not in OWASP Top 10 list
        v2 = TaxonomyService.verify_claim("134", "OWASP-A01:2025")
        self.assertEqual(v2["status"], "unverified")
        self.assertEqual(v2["label"], "Scanner claim")

        # 3. Conflict: CWE-1173 maps to A04/A06, but claimed as A02
        v3 = TaxonomyService.verify_claim("1173", "OWASP-A02:2025")
        self.assertEqual(v3["status"], "conflict")
        self.assertEqual(v3["label"], "Category conflict")

    # -------------------------------------------------------------------------
    # Migrations 117 & 118
    # -------------------------------------------------------------------------
    def test_migration_117_purges_unsupported_tags(self):
        from models.native import NativeFinding
        from services.migration_service import _migrate_117_drop_unsupported_owasp_edition_tags

        f = NativeFinding(
            test_id=self.test_obj.id, title="Tag purge test", severity="Medium",
            cwe="89", file_path="test.py", line=1,
            date=date.today(), tags=["OWASP-A01:2017", "OWASP-A05:2025", "sast"],
        )
        self.db.session.add(f)
        self.db.session.commit()

        _migrate_117_drop_unsupported_owasp_edition_tags(self.app)
        self.db.session.refresh(f)

        self.assertNotIn("OWASP-A01:2017", f.tags)
        self.assertIn("OWASP-A05:2025", f.tags)
        self.assertIn("sast", f.tags)

    def test_migration_118_backfills_curated_tags(self):
        from models.native import NativeFinding
        from services.migration_service import _migrate_118_backfill_owasp_tags_from_cwe

        f = NativeFinding(
            test_id=self.test_obj.id, title="Backfill test", severity="High",
            cwe="352", file_path="test.py", line=1,
            date=date.today(), tags=["sast"],
        )
        self.db.session.add(f)
        self.db.session.commit()

        _migrate_118_backfill_owasp_tags_from_cwe(self.app)
        self.db.session.refresh(f)

        self.assertIn("OWASP-A01:2025", f.tags)
        self.assertIn("OWASP-A01:2021", f.tags)
        self.assertIn("sast", f.tags)


if __name__ == "__main__":
    unittest.main()
