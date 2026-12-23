"""OWASP editions the app has no catalog for must never reach the data or a
category page.

OWASP renumbers its categories between editions: 2017's A01 is Injection,
2021's and 2025's A01 is Broken Access Control. Semgrep tags a rule with every
edition it knows, so findings arrived carrying `OWASP-A01:2017` next to the
correct `OWASP-A03:2021`/`OWASP-A05:2025`. Two things then went wrong at once:

  * `routes/standards.py` matched `OWASP-<code>:%` with no edition, so those
    SQL Injection findings were counted on the 2025 Broken Access Control
    page -- 58 active findings across three categories in production.
  * `templates/finding.html` rendered a 2017 badge that could open neither a
    card nor a guide page, because `TaxonomyService` (correctly) refuses to
    resolve an edition it has no catalog for.

The fix is one rule applied at three layers: ingest, query and data. This file
covers ingest and query; the card rendering is in
test_finding_owasp_standard_card.py.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class SupportedOwaspTagTest(unittest.TestCase):
    """The single rule the other layers are built on."""

    def test_known_editions_accepted_unknown_rejected(self):
        from services.standards_data import is_supported_owasp_tag

        for good in ("OWASP-A01:2025", "OWASP-A01:2021", "OWASP-API1:2023",
                     "owasp-a05:2025"):
            self.assertTrue(is_supported_owasp_tag(good), good)

        for bad in ("OWASP-A01:2017", "OWASP-A07:2017", "OWASP-A99:2025",
                    "OWASP-A01", "", None, "security"):
            self.assertFalse(is_supported_owasp_tag(bad), repr(bad))

    def test_supported_versions_follow_the_catalogs(self):
        """Derived, not hardcoded: adding a catalog must enable its edition
        everywhere at once."""
        from services import standards_data

        self.assertEqual(
            standards_data.SUPPORTED_OWASP_VERSIONS,
            frozenset(standards_data._OWASP_CATALOGS_BY_VERSION),
        )
        self.assertNotIn("2017", standards_data.SUPPORTED_OWASP_VERSIONS)


class SarifParserEditionFilterTest(unittest.TestCase):

    def _parse(self, rule_tags):
        import io
        import json as _json
        from services.parsers.sarif import SARIFParser
        report = {
            "runs": [{
                "tool": {"driver": {
                    "name": "Semgrep",
                    "rules": [{
                        "id": "rule.one",
                        "name": "rule.one",
                        "shortDescription": {"text": "Some issue"},
                        "properties": {"tags": rule_tags, "precision": "very-high"},
                    }],
                }},
                "results": [{
                    "ruleId": "rule.one",
                    "level": "warning",
                    "message": {"text": "Some issue"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "src/app.ts"},
                        "region": {"startLine": 10},
                    }}],
                }],
            }]
        }
        buf = io.BytesIO(_json.dumps(report).encode())
        return SARIFParser().parse(buf, "report.sarif")

    def test_unsupported_edition_tag_never_enters_the_finding(self):
        findings = self._parse(["CWE-89: SQL Injection",
                                "OWASP-A01:2017",
                                "OWASP-A03:2021",
                                "OWASP-A05:2025"])
        self.assertEqual(len(findings), 1)
        tags = [str(t).upper() for t in findings[0].tags]

        self.assertNotIn("OWASP-A01:2017", tags)
        self.assertIn("OWASP-A03:2021", tags)
        self.assertIn("OWASP-A05:2025", tags)

    def test_edition_filter_does_not_disturb_the_other_tags(self):
        """The filter is scoped to OWASP tags: the parser's own vocabulary
        (`sarif`, `sast`, `semgrep`, the precision tag and Semgrep's
        `security`) must come through exactly as before."""
        findings = self._parse(["security", "OWASP-A01:2017"])
        tags = [str(t) for t in findings[0].tags]

        for expected in ("sarif", "sast", "semgrep", "security",
                         "semgrep-precision:very-high"):
            self.assertIn(expected, tags)
        self.assertFalse(any("2017" in t for t in tags))


class StandardsCategoryPageEditionTest(unittest.TestCase):
    """The query half: a wrong-edition tag must not match a category page."""

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

        from models.native import (
            NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
            NativeScanTool, NativeTest,
        )
        pt = NativeProduct(name="T")
        self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name="P", prod_type_id=pt.id)
        self.db.session.add(prod); self.db.session.flush()
        eng = NativeEngagement(name="E", product_id=prod.id)
        self.db.session.add(eng); self.db.session.flush()
        env = NativeEnvironment(name="prod", project_id=eng.id, product_id=prod.id)
        self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Semgrep")
        self.db.session.add(tool); self.db.session.flush()
        self.test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id,
                                   scan_date=date.today())
        self.db.session.add(self.test_obj)
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _finding(self, tags, cwe=None, title="finding"):
        from models.native import NativeFinding
        f = NativeFinding(test_id=self.test_obj.id, title=title, severity="Medium",
                          date=date.today(), tags=tags, cwe=cwe, active=True)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    def test_2017_tag_does_not_land_on_the_same_numbered_2025_page(self):
        """2017's A01 is Injection; 2025's A01 is Broken Access Control. A
        SQL Injection finding must not be counted under access control."""
        from routes.standards import _get_active_finding_count_for_category
        from services.standards_data import OWASP_TOP_10_2025

        # No CWE: isolate the tag match from the CWE-based condition.
        self._finding(tags=["OWASP-A01:2017"], title="SQL Injection")

        a01_2025 = dict(OWASP_TOP_10_2025["A01"], version="2025",
                        tag="OWASP-A01:2025", code="A01")
        self.assertEqual(_get_active_finding_count_for_category(a01_2025), 0)

    def test_matching_edition_still_counts(self):
        from routes.standards import _get_active_finding_count_for_category
        from services.standards_data import OWASP_TOP_10_2025

        self._finding(tags=["OWASP-A01:2025"], title="Real access control issue")

        a01_2025 = dict(OWASP_TOP_10_2025["A01"], version="2025",
                        tag="OWASP-A01:2025", code="A01")
        self.assertEqual(_get_active_finding_count_for_category(a01_2025), 1)

    def test_migration_117_strips_unsupported_edition_tags(self):
        from services.migration_service import _migrate_117_drop_unsupported_owasp_edition_tags
        from models.native import NativeFinding

        dirty = self._finding(tags=["semgrep", "OWASP-A01:2017", "OWASP-A05:2025"])
        clean = self._finding(tags=["semgrep", "OWASP-A05:2025"])

        _migrate_117_drop_unsupported_owasp_edition_tags(self.app)
        self.db.session.expire_all()

        self.assertEqual(sorted(self.db.session.get(NativeFinding, dirty.id).tags),
                         ["OWASP-A05:2025", "semgrep"])
        # Untouched rows keep their tag list exactly as it was.
        self.assertEqual(sorted(self.db.session.get(NativeFinding, clean.id).tags),
                         ["OWASP-A05:2025", "semgrep"])


if __name__ == "__main__":
    unittest.main()
