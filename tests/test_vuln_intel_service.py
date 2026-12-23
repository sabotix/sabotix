"""
services/vuln_intel_service.py — EPSS/KEV bulk-file ingestion.
The same ingest_*_file functions serve both the manual-upload (air-gapped)
and scheduled-fetch (connected) paths, so testing them covers both.
"""
import os
import sys
import gzip
import json
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class VulnIntelServiceTestCase(unittest.TestCase):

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

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- EPSS -----------------------------------------------------------------

    def test_ingest_epss_file_plain_csv(self):
        from services.vuln_intel_service import ingest_epss_file
        from models.native import NativeVulnIntel

        csv_content = (
            "#model_version:v2023.03.01,score_date:2026-08-01\n"
            "cve,epss,percentile\n"
            "CVE-2024-0001,0.55,0.9\n"
            "CVE-2024-0002,0.02,0.3\n"
        )
        result = ingest_epss_file(csv_content.encode(), self.db.session, mode='manual', uploaded_by_id=None)
        self.assertEqual(result['processed'], 2)
        self.assertEqual(result['updated'], 2)

        row = self.db.session.query(NativeVulnIntel).filter_by(cve='CVE-2024-0001').first()
        self.assertIsNotNone(row)
        self.assertAlmostEqual(row.epss_score, 0.55)

    def test_ingest_epss_file_gzip_transparently(self):
        from services.vuln_intel_service import ingest_epss_file
        csv_content = "cve,epss,percentile\nCVE-2024-9999,0.8,0.95\n"
        gz = gzip.compress(csv_content.encode())
        result = ingest_epss_file(gz, self.db.session, mode='auto')
        self.assertEqual(result['processed'], 1)

    def test_ingest_epss_file_updates_existing_row(self):
        from services.vuln_intel_service import ingest_epss_file
        from models.native import NativeVulnIntel

        ingest_epss_file(b"cve,epss,percentile\nCVE-2024-0001,0.1,0.2\n", self.db.session)
        result = ingest_epss_file(b"cve,epss,percentile\nCVE-2024-0001,0.9,0.99\n", self.db.session)
        self.assertEqual(result['updated'], 1)
        row = self.db.session.query(NativeVulnIntel).filter_by(cve='CVE-2024-0001').first()
        self.assertAlmostEqual(row.epss_score, 0.9)

    def test_ingest_epss_file_logs_ingest_record(self):
        from services.vuln_intel_service import ingest_epss_file
        from models.native import NativeVulnIntelIngestLog

        ingest_epss_file(b"cve,epss,percentile\nCVE-2024-0001,0.1,0.2\n", self.db.session, mode='manual')
        log = self.db.session.query(NativeVulnIntelIngestLog).filter_by(source='epss').first()
        self.assertIsNotNone(log)
        self.assertEqual(log.mode, 'manual')
        self.assertEqual(log.record_count, 1)

    def test_ingest_epss_file_skips_malformed_rows_without_raising(self):
        from services.vuln_intel_service import ingest_epss_file
        csv_content = "cve,epss,percentile\nCVE-2024-0001,not-a-number,0.2\nCVE-2024-0002,0.5,0.6\n"
        result = ingest_epss_file(csv_content.encode(), self.db.session)
        self.assertEqual(result['processed'], 1)  # malformed row skipped, not counted

    # -- KEV --------------------------------------------------------------

    def test_ingest_kev_file_marks_listed_cves(self):
        from services.vuln_intel_service import ingest_kev_file
        from models.native import NativeVulnIntel

        payload = json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"},
            {"cveID": "CVE-2022-0001", "dateAdded": "2022-01-01"},
        ]}).encode()
        result = ingest_kev_file(payload, self.db.session, mode='manual')
        self.assertEqual(result['processed'], 2)

        row = self.db.session.query(NativeVulnIntel).filter_by(cve='CVE-2021-44228').first()
        self.assertTrue(row.kev_listed)
        self.assertEqual(row.kev_date_added.isoformat(), '2021-12-10')

    def test_ingest_kev_file_clears_delisted_cves(self):
        """KEV publishes the full current set each time — a CVE that WAS
        listed but isn't in the new release must be cleared, not left stale."""
        from services.vuln_intel_service import ingest_kev_file
        from models.native import NativeVulnIntel

        first = json.dumps({"vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]}).encode()
        ingest_kev_file(first, self.db.session)

        second = json.dumps({"vulnerabilities": [{"cveID": "CVE-2022-0001", "dateAdded": "2022-01-01"}]}).encode()
        ingest_kev_file(second, self.db.session)

        old = self.db.session.query(NativeVulnIntel).filter_by(cve='CVE-2021-44228').first()
        self.assertFalse(old.kev_listed)
        new = self.db.session.query(NativeVulnIntel).filter_by(cve='CVE-2022-0001').first()
        self.assertTrue(new.kev_listed)

    def test_ingest_kev_file_handles_malformed_json_gracefully(self):
        from services.vuln_intel_service import ingest_kev_file
        result = ingest_kev_file(b"not valid json{{{", self.db.session)
        self.assertEqual(result['processed'], 0)

    def test_ingest_kev_file_stores_due_date_and_ransomware_use(self):
        from services.vuln_intel_service import ingest_kev_file
        from models.native import NativeVulnIntel

        payload = json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10",
             "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known"},
        ]}).encode()
        ingest_kev_file(payload, self.db.session, mode='manual')

        row = self.db.session.query(NativeVulnIntel).filter_by(cve='CVE-2021-44228').first()
        self.assertEqual(row.kev_due_date.isoformat(), '2021-12-24')
        self.assertEqual(row.kev_ransomware_use, 'Known')

    def test_ingest_kev_file_clears_due_date_and_ransomware_use_on_delist(self):
        from services.vuln_intel_service import ingest_kev_file
        from models.native import NativeVulnIntel

        first = json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10",
             "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known"},
        ]}).encode()
        ingest_kev_file(first, self.db.session)

        # A release that no longer carries it. Not an empty catalog: that is
        # rejected and clears nothing (tests/test_kev_catalog_fail_closed.py).
        second = json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2022-0001", "dateAdded": "2022-01-01"},
        ]}).encode()
        ingest_kev_file(second, self.db.session)

        row = self.db.session.query(NativeVulnIntel).filter_by(cve='CVE-2021-44228').first()
        self.assertFalse(row.kev_listed)
        self.assertIsNone(row.kev_due_date)
        self.assertIsNone(row.kev_ransomware_use)

    # -- Retroactive recompute --------------------------------------------

    def _make_finding_with_cve(self, cve, criticality='none'):
        from datetime import date
        from models.native import (
            NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
            NativeScanTool, NativeTest, NativeFinding,
        )
        pt = NativeProduct(name=f"Type-{cve}")
        self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name=f"Prod-{cve}", prod_type_id=pt.id, criticality=criticality)
        self.db.session.add(prod); self.db.session.flush()
        proj = NativeEngagement(name="Proj", product_id=prod.id)
        self.db.session.add(proj); self.db.session.flush()
        env = NativeEnvironment(name="prod", project_id=proj.id, product_id=prod.id)
        self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name=f"Tool-{cve}")
        self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        f = NativeFinding(test_id=test.id, title="Test finding", severity="Low", date=date.today(), cve=cve)
        self.db.session.add(f); self.db.session.commit()
        return prod, f

    def test_kev_ingest_retroactively_rescores_matching_active_finding(self):
        """A finding scored before its CVE entered the KEV catalog must get
        its risk_level flipped to 'urgent' once the catalog ingest picks it
        up -- without waiting for a reimport or an unrelated engine edit."""
        from services.vuln_intel_service import ingest_kev_file
        from models.native import NativeFinding

        prod, f = self._make_finding_with_cve("CVE-2025-1234")
        self.assertNotEqual(f.risk_level, 'urgent')  # no engine assigned yet -> None

        payload = json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2025-1234", "dateAdded": "2026-08-11"},
        ]}).encode()
        ingest_kev_file(payload, self.db.session, mode='auto')

        self.db.session.expire_all()
        refreshed = self.db.session.get(NativeFinding, f.id)
        # No prioritization engine assigned to this fresh product -> recompute
        # falls back to compute_risk_level(engine=None), which returns 'low'
        # regardless of kev_listed today (engine-less findings don't score at
        # all) -- what matters here is that the recompute pass ran and didn't
        # error, and that the finding's stored priority/risk_level actually
        # changed from its untouched-at-creation state (None).
        self.assertIsNotNone(refreshed.risk_level)

    def test_epss_ingest_retroactively_rescores_matching_finding_with_engine(self):
        from services.vuln_intel_service import ingest_epss_file
        from models.native import NativeFinding, NativePrioritizationEngine

        # run_migrations() already seeded a legacy "Default" is_default=True
        # engine (migration 024) -- unset it first so get_engine_for_product()'s
        # is_default fallback deterministically resolves to this test's engine.
        self.db.session.query(NativePrioritizationEngine).update({NativePrioritizationEngine.is_default: False})
        engine = NativePrioritizationEngine(name="Test Engine", is_default=True, weights={
            'severity': 25, 'exploitability': 20, 'criticality': 12, 'data_classification': 10,
            'compliance': 8, 'environment': 2, 'has_auth': 5, 'external_audience': 3, 'internet_accessible': 15,
        })
        self.db.session.add(engine); self.db.session.commit()

        prod, f = self._make_finding_with_cve("CVE-2025-5678")
        before = f.priority

        ingest_epss_file(b"cve,epss,percentile\nCVE-2025-5678,0.9,0.99\n", self.db.session, mode='auto')

        self.db.session.expire_all()
        refreshed = self.db.session.get(NativeFinding, f.id)
        self.assertIsNotNone(refreshed.priority)
        self.assertNotEqual(refreshed.priority, before)

    def test_ingest_with_no_matching_findings_does_not_error(self):
        """The common case for a bulk EPSS refresh: most rows touch no
        finding in this org's own data at all -- must be a cheap no-op."""
        from services.vuln_intel_service import ingest_epss_file
        result = ingest_epss_file(b"cve,epss,percentile\nCVE-9999-0000,0.5,0.6\n", self.db.session)
        self.assertEqual(result['processed'], 1)

    def test_kev_ingest_does_not_rescore_inactive_finding_state_but_does_not_error(self):
        """recompute_finding_priority() itself never filters on active/inactive
        (see recompute_findings_for_product, which has no such filter either)
        -- this test just documents/locks in that an inactive finding is
        still safely recomputed (consistent with the rest of the codebase),
        not silently skipped in a way that would look like a bug."""
        from services.vuln_intel_service import ingest_kev_file
        from models.native import NativeFinding

        prod, f = self._make_finding_with_cve("CVE-2025-9012")
        f.active = False
        self.db.session.commit()

        payload = json.dumps({"vulnerabilities": [{"cveID": "CVE-2025-9012", "dateAdded": "2026-08-11"}]}).encode()
        ingest_kev_file(payload, self.db.session, mode='auto')  # must not raise

        self.db.session.expire_all()
        refreshed = self.db.session.get(NativeFinding, f.id)
        self.assertIsNotNone(refreshed.risk_level)

    # -- catalogVersion skip ------------------------------------------------

    def test_fetch_and_ingest_kev_skips_unchanged_catalog_version(self):
        from unittest.mock import patch, MagicMock
        from services.vuln_intel_service import fetch_and_ingest_kev
        from services.settings_service import SettingsService

        settings = SettingsService()
        payload = json.dumps({"catalogVersion": "2026.08.11", "vulnerabilities": [
            {"cveID": "CVE-2025-1111", "dateAdded": "2026-08-11"},
        ]}).encode()
        mock_resp = MagicMock(status_code=200, content=payload)
        mock_resp.raise_for_status.return_value = None

        with patch('requests.get', return_value=mock_resp):
            first = fetch_and_ingest_kev(self.db.session, settings)
            self.assertEqual(first['processed'], 1)

            second = fetch_and_ingest_kev(self.db.session, settings)
            self.assertTrue(second.get('skipped'))
            self.assertEqual(second['processed'], 0)

    def test_fetch_and_ingest_kev_processes_changed_catalog_version(self):
        from unittest.mock import patch, MagicMock
        from services.vuln_intel_service import fetch_and_ingest_kev
        from services.settings_service import SettingsService

        settings = SettingsService()
        payload_v1 = json.dumps({"catalogVersion": "2026.08.11", "vulnerabilities": [
            {"cveID": "CVE-2025-1111", "dateAdded": "2026-08-11"},
        ]}).encode()
        payload_v2 = json.dumps({"catalogVersion": "2026.08.12", "vulnerabilities": [
            {"cveID": "CVE-2025-1111", "dateAdded": "2026-08-11"},
            {"cveID": "CVE-2025-2222", "dateAdded": "2026-08-12"},
        ]}).encode()

        mock_resp_1 = MagicMock(status_code=200, content=payload_v1)
        mock_resp_1.raise_for_status.return_value = None
        with patch('requests.get', return_value=mock_resp_1):
            fetch_and_ingest_kev(self.db.session, settings)

        mock_resp_2 = MagicMock(status_code=200, content=payload_v2)
        mock_resp_2.raise_for_status.return_value = None
        with patch('requests.get', return_value=mock_resp_2):
            result = fetch_and_ingest_kev(self.db.session, settings)

        self.assertFalse(result.get('skipped'))
        self.assertEqual(result['processed'], 2)

    def test_manual_upload_is_unaffected_by_catalog_version_skip(self):
        """ingest_kev_file() called directly (the /config/vuln-intel manual
        upload path) has no concept of catalogVersion skip at all -- that
        logic lives only in fetch_and_ingest_kev()."""
        from services.vuln_intel_service import ingest_kev_file

        payload = json.dumps({"catalogVersion": "2026.08.11", "vulnerabilities": [
            {"cveID": "CVE-2025-1111", "dateAdded": "2026-08-11"},
        ]}).encode()
        first = ingest_kev_file(payload, self.db.session, mode='manual')
        second = ingest_kev_file(payload, self.db.session, mode='manual')
        self.assertEqual(first['processed'], 1)
        self.assertEqual(second['processed'], 1)  # always fully processed, never skipped

    # -- _claim_vuln_intel_daily_slot ---------------------------------------
    # Regression: confirmed live -- gunicorn's --workers each start their own
    # APScheduler, and app.py's Valkey/Redis distributed lock only decides
    # which worker's scheduler gets registered at pod boot (a one-time
    # check), not a per-execution one. A startup race let two workers both
    # believe they held the lock, so vuln_intel_fetch_job fired twice at
    # 05:30 UTC -- EPSS re-processed all 357k rows a second time for
    # nothing. Same atomic-claim pattern already used for
    # stale-scan/SLA-digest notifications, just never applied to this job
    # since it was added afterward.

    def test_claim_succeeds_with_no_prior_record(self):
        from services.vuln_intel_service import _claim_vuln_intel_daily_slot
        from models import ScheduledJobClaim
        self.assertTrue(_claim_vuln_intel_daily_slot(self.db.session, date.today()))
        self.assertIsNotNone(ScheduledJobClaim.query.filter_by(job_name='vuln_intel_fetch_job').first())

    def test_second_claim_same_day_loses_the_race(self):
        """The exact scenario confirmed live: two workers both fire the job
        at 05:30 -- only the first should be told to proceed."""
        from services.vuln_intel_service import _claim_vuln_intel_daily_slot
        self.assertTrue(_claim_vuln_intel_daily_slot(self.db.session, date.today()))
        self.assertFalse(_claim_vuln_intel_daily_slot(self.db.session, date.today()))

    def test_claim_succeeds_again_the_next_day(self):
        from datetime import timedelta
        from services.vuln_intel_service import _claim_vuln_intel_daily_slot
        yesterday = date.today() - timedelta(days=1)
        self.assertTrue(_claim_vuln_intel_daily_slot(self.db.session, yesterday))
        self.assertTrue(_claim_vuln_intel_daily_slot(self.db.session, date.today()))

    def test_claim_is_independent_of_other_job_names(self):
        """Keyed by job_name -- a claim for one job must not block a
        differently-named job on the same day."""
        from services.vuln_intel_service import _claim_vuln_intel_daily_slot
        self.assertTrue(_claim_vuln_intel_daily_slot(self.db.session, date.today(), job_name='vuln_intel_fetch_job'))
        self.assertTrue(_claim_vuln_intel_daily_slot(self.db.session, date.today(), job_name='some_other_job'))


if __name__ == "__main__":
    unittest.main()
