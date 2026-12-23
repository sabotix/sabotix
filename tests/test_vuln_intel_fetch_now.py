"""
/config/vuln-intel — 'Fetch Now' actions (fetch_now_epss / fetch_now_kev).

Previously the only way to get real EPSS/KEV data was to enable the daily
06:00 auto-fetch and wait, or manually download+upload the files yourself —
no way to trigger a connected-deployment fetch on demand. These two actions
call the same fetch_and_ingest_epss()/fetch_and_ingest_kev() the daily cron
job uses, synchronously, from the admin UI.
"""
import os
import sys
import json
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class VulnIntelFetchNowTestCase(unittest.TestCase):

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

        from models import db as _db, User
        self.db = _db

        self.admin = User(id="admin1", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        self.db.session.add(self.admin)
        self.db.session.flush()

        from models.native import NativeAppUser
        self.db.session.add(NativeAppUser(email="admin@test.com", first_name="Admin", last_name="", username="admin"))
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    def test_fetch_now_epss_ingests_and_flashes_success(self):
        from models.native import NativeVulnIntel
        self._login()

        mock_resp = MagicMock(status_code=200, content=b"cve,epss,percentile\nCVE-2025-0001,0.6,0.9\n")
        mock_resp.raise_for_status.return_value = None
        with patch('requests.get', return_value=mock_resp):
            resp = self.client.post("/config/vuln-intel", data={"action": "fetch_now_epss"}, follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"EPSS fetch complete", resp.data)
        row = self.db.session.query(NativeVulnIntel).filter_by(cve="CVE-2025-0001").first()
        self.assertIsNotNone(row)
        self.assertAlmostEqual(row.epss_score, 0.6)

    def test_fetch_now_kev_ingests_and_flashes_success(self):
        from models.native import NativeVulnIntel
        self._login()

        payload = json.dumps({"vulnerabilities": [{"cveID": "CVE-2025-0002", "dateAdded": "2026-08-11"}]}).encode()
        mock_resp = MagicMock(status_code=200, content=payload)
        mock_resp.raise_for_status.return_value = None
        with patch('requests.get', return_value=mock_resp):
            resp = self.client.post("/config/vuln-intel", data={"action": "fetch_now_kev"}, follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"KEV fetch complete", resp.data)
        row = self.db.session.query(NativeVulnIntel).filter_by(cve="CVE-2025-0002").first()
        self.assertIsNotNone(row)
        self.assertTrue(row.kev_listed)

    def test_fetch_now_epss_network_failure_flashes_error_not_500(self):
        self._login()
        with patch('requests.get', side_effect=Exception("connection refused")):
            resp = self.client.post("/config/vuln-intel", data={"action": "fetch_now_epss"}, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Failed to fetch EPSS data", resp.data)

    def test_fetch_now_kev_skipped_unchanged_catalog_flashes_info(self):
        self._login()
        payload = json.dumps({"catalogVersion": "2026.08.11", "vulnerabilities": [
            {"cveID": "CVE-2025-0003", "dateAdded": "2026-08-11"},
        ]}).encode()
        mock_resp = MagicMock(status_code=200, content=payload)
        mock_resp.raise_for_status.return_value = None
        with patch('requests.get', return_value=mock_resp):
            self.client.post("/config/vuln-intel", data={"action": "fetch_now_kev"}, follow_redirects=True)
            resp = self.client.post("/config/vuln-intel", data={"action": "fetch_now_kev"}, follow_redirects=True)

        self.assertIn(b"unchanged since the last fetch", resp.data)


if __name__ == "__main__":
    unittest.main()
