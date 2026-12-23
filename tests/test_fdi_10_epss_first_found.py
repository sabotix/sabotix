"""
FDI-10 — EPSS when a finding was first found.

`NativeFinding.epss_score` is written once, when the import creates the
finding, from the import's own bulk intel lookup. It is history: the live value
always comes from NativeVulnIntel, and the column never stands in for it.

1. A new finding anchors the live EPSS; the page shows today's value and the
   first-found one.
2. A reimport or a deduplicated import never moves the anchor.
3. No intel row (or a failed lookup) anchors nothing.
4. Priority and the automatic-action gate ignore the anchor.
5. The import does not query the intel table more than it already did.
"""
import io
import json
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support  # noqa: E402
from tests import sql_counter

CVE = "CVE-2021-0001"


def _report(cve=CVE):
    return io.BytesIO(json.dumps({
        "SchemaVersion": 2,
        "ArtifactName": "app:v1",
        "Results": [{
            "Target": "requirements.txt",
            "Class": "lang-pkgs",
            "Type": "pip",
            "Vulnerabilities": [
                {"VulnerabilityID": cve, "PkgName": "somelib",
                 "InstalledVersion": "1.0.0", "Severity": "HIGH",
                 "Description": "vuln 1"},
            ],
        }],
    }).encode())


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class FirstFoundEpssHelperTestCase(unittest.TestCase):
    """`first_found_epss` — no database."""

    def test_unknown_values_anchor_nothing(self):
        from types import SimpleNamespace
        from services.threat_intel_service import first_found_epss, _IntelMap

        live = _IntelMap({CVE: SimpleNamespace(epss_score=0.041)})
        self.assertEqual(first_found_epss(CVE, live), 0.041)
        self.assertIsNone(first_found_epss(None, live))
        self.assertIsNone(first_found_epss("CVE-2099-0001", live), "no row")
        self.assertIsNone(first_found_epss(CVE, _IntelMap({CVE: SimpleNamespace(epss_score=None)})),
                          "row without EPSS")
        failed = _IntelMap({CVE: SimpleNamespace(epss_score=0.041)})
        failed.failed = True
        self.assertIsNone(first_found_epss(CVE, failed), "a failed lookup is not a value")
        self.assertIsNone(first_found_epss(CVE, None))


@patch("services.notification_service.NotificationService.schedule_scan_notification")
@patch("services.ai_review_service.trigger_batch_ai_review")
class EpssFirstFoundImportTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db, User
        from models.native import NativeAppUser
        self.db = db
        admin = User(id="admin", name="Admin", email="admin@test.com")
        admin.role = "admin"
        db.session.add(admin)
        db.session.add(NativeAppUser(email="admin@test.com", first_name="Admin", last_name="", username="admin"))
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers ---------------------------------------------------------------

    def _import(self, cve=CVE, reimport=False, build_id='1'):
        from services.import_service import ImportService
        svc = ImportService(self.db.session)
        call = svc.reimport_scan if reimport else svc.import_scan
        return call(product_name='SecApp', project_name='backend', environment_name='main',
                    scan_type='Trivy Scan', branch_tag='main', build_id=build_id,
                    commit_hash=build_id * 40, file_obj=_report(cve), filename='trivy.json')

    def _set_live_epss(self, epss, cve=CVE):
        from models.native import NativeVulnIntel
        row = self.db.session.get(NativeVulnIntel, cve)
        if row is None:
            self.db.session.add(NativeVulnIntel(cve=cve, epss_score=epss, kev_listed=False,
                                                updated_at=_now()))
        else:
            row.epss_score = epss
            row.updated_at = _now()
        self.db.session.commit()

    def _findings(self, cve=CVE):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.query(NativeFinding).filter_by(cve=cve).all()

    def _page(self, finding_id):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = "admin"
            sess["_fresh"] = True
        resp = self.client.get(f"/finding/{finding_id}")
        self.assertEqual(resp.status_code, 200)
        return resp.data.decode("utf-8")

    # -- 1. anchor + page ------------------------------------------------------

    def test_new_finding_anchors_the_live_epss_and_the_page_shows_both(self, _ai, _n):
        from services.threat_intel_service import resolve_intel, SOURCE_INTEL
        self._set_live_epss(0.041)
        self._import()
        [finding] = self._findings()
        self.assertAlmostEqual(finding.epss_score, 0.041)

        self._set_live_epss(0.382)
        intel = resolve_intel(self._findings()[0], session=self.db.session)
        self.assertAlmostEqual(intel.epss, 0.382)
        self.assertEqual(intel.epss_source, SOURCE_INTEL)
        self.assertAlmostEqual(intel.epss_first_found, 0.041)

        html = self._page(finding.id)
        self.assertIn("38.2%", html)
        self.assertIn("EPSS was 4.1% when this finding was first found", html)

    # -- 2. reimport / dedup ---------------------------------------------------

    def test_reimport_and_deduplicated_import_keep_the_anchor(self, _ai, _n):
        self._set_live_epss(0.041)
        self._import(build_id='1')
        [finding] = self._findings()
        self._set_live_epss(0.382)

        self._import(reimport=True, build_id='2')
        self._import(reimport=False, build_id='3')

        findings = self._findings()
        self.assertEqual([f.id for f in findings], [finding.id], "matched, not recreated")
        self.assertAlmostEqual(findings[0].epss_score, 0.041)

    # -- 3. nothing to anchor --------------------------------------------------

    def test_cve_without_intel_row_anchors_nothing(self, _ai, _n):
        self._import()
        [finding] = self._findings()
        self.assertIsNone(finding.epss_score)

        html = self._page(finding.id)
        self.assertIn("No record", html)
        self.assertNotIn("when this finding was first found", html)

    def test_a_failed_bulk_lookup_anchors_nothing(self, _ai, _n):
        from services.threat_intel_service import _IntelMap
        self._set_live_epss(0.041)

        def failed_lookup(_cves):
            result = _IntelMap()
            result.failed = True
            return result

        with patch("services.priority_service.bulk_lookup_vuln_intel", side_effect=failed_lookup):
            self._import()
        [finding] = self._findings()
        self.assertIsNone(finding.epss_score)

    # -- 4. scoring ignores the anchor -----------------------------------------

    def test_priority_and_the_automatic_action_gate_ignore_the_anchor(self, _ai, _n):
        from models.native import NativeFinding, NativeProject
        from services.priority_service import recompute_finding_priority
        from services.threat_intel_service import auto_action_blocker

        self._set_live_epss(0.041)
        self._import()
        [anchored] = self._findings()
        self._set_live_epss(0.382)

        twin = NativeFinding(test_id=anchored.test_id, title=anchored.title, severity=anchored.severity,
                             cve=CVE, component_name=anchored.component_name,
                             component_version=anchored.component_version, active=True,
                             date=anchored.date, epss_score=None)
        self.db.session.add(twin)
        self.db.session.flush()
        project = self.db.session.get(NativeProject, anchored.test.environment.product_id)
        for finding in (anchored, twin):
            recompute_finding_priority(finding, project, self.db.session)
        self.db.session.commit()

        self.assertIsNotNone(anchored.priority)
        self.assertEqual(anchored.priority, twin.priority)
        self.assertEqual(anchored.risk_level, twin.risk_level)
        self.assertEqual(auto_action_blocker(anchored, session=self.db.session),
                         auto_action_blocker(twin, session=self.db.session))

        # Without a live row the anchor is not scored either.
        other_cve = "CVE-2099-0002"
        for finding, first in ((anchored, 0.9), (twin, None)):
            finding.cve, finding.epss_score = other_cve, first
            recompute_finding_priority(finding, project, self.db.session)
        self.assertEqual(anchored.priority, twin.priority)

    # -- 5. no extra query -----------------------------------------------------

    def test_the_import_reads_the_intel_table_once(self, _ai, _n):
        self._set_live_epss(0.041)
        with sql_counter.statements(self.db.engine, where=lambda s, p: 'n_vuln_intel' in s
                                    and 'n_vuln_intel_ingest_log' not in s) as statements:
            self._import()
        self.assertEqual(len(statements), 1, statements)
        self.assertAlmostEqual(self._findings()[0].epss_score, 0.041)


if __name__ == "__main__":
    unittest.main()
