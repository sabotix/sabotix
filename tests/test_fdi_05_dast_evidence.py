"""FDI-05: structured ZAP evidence survives import and reimport."""
import io
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from services.parsers.zap import ZAPParser  # noqa: E402
from tests import pg_support  # noqa: E402


def _zap_report(*, evidence="first-marker", otherinfo="first context"):
    return f"""<?xml version="1.0"?>
<OWASPZAPReport>
  <site name="https://example.test" host="example.test" port="443" ssl="true">
    <alerts><alertitem>
      <alert>Cross Site Scripting (Reflected)</alert>
      <riskdesc>High (Medium)</riskdesc>
      <desc>Reflected input was observed.</desc>
      <solution>Encode untrusted output.</solution>
      <cweid>79</cweid>
      <otherinfo>{otherinfo}</otherinfo>
      <instances><instance>
        <uri>https://example.test/search</uri>
        <method>POST</method>
        <param>q</param>
        <attack>&lt;script&gt;alert(1)&lt;/script&gt;</attack>
        <evidence>{evidence}</evidence>
      </instance></instances>
    </alertitem></alerts>
  </site>
</OWASPZAPReport>""".encode()


class ZAPStructuredEvidenceParserTestCase(unittest.TestCase):

    def test_parser_bounds_untrusted_evidence_fields(self):
        oversized = "x" * 5000
        finding = ZAPParser().parse(
            io.BytesIO(_zap_report(evidence=oversized, otherinfo=oversized)),
            "zap.xml",
        )[0]

        self.assertEqual(finding.dast_evidence["method"], "POST")
        self.assertEqual(finding.dast_evidence["attack"], "<script>alert(1)</script>")
        self.assertEqual(len(finding.dast_evidence["evidence"]), 4000)
        self.assertEqual(len(finding.dast_evidence["otherinfo"]), 4000)


class ZAPStructuredEvidenceImportTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def _import(self, payload, *, reimport=False, build_id="100"):
        from models import db
        from services.import_service import ImportService
        service = ImportService(db.session)
        method = service.reimport_scan if reimport else service.import_scan
        return method(
            product_name="SecApp",
            project_name="frontend",
            environment_name="main",
            scan_type="ZAP Scan",
            file_obj=io.BytesIO(payload),
            filename="zap.xml",
            branch_tag="main",
            commit_hash=("b" if reimport else "a") * 40,
            build_id=build_id,
            scan_date=date.today(),
        )

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_reimport_updates_evidence_without_changing_finding_identity(self, _ai, _notify):
        from models import db, NativeFinding

        self._import(_zap_report())
        first = db.session.query(NativeFinding).one()
        finding_id = first.id
        self.assertEqual(first.dast_evidence["uri"], "https://example.test/search")
        self.assertEqual(first.dast_evidence["method"], "POST")
        self.assertEqual(first.dast_evidence["param"], "q")
        self.assertEqual(first.dast_evidence["evidence"], "first-marker")

        self._import(
            _zap_report(evidence="second-marker", otherinfo="updated context"),
            reimport=True,
            build_id="101",
        )
        findings = db.session.query(NativeFinding).all()

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].id, finding_id)
        self.assertEqual(findings[0].dast_evidence["evidence"], "second-marker")
        self.assertEqual(findings[0].dast_evidence["otherinfo"], "updated context")


if __name__ == "__main__":
    unittest.main()
