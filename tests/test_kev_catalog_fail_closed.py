"""A KEV file that is not a full catalog changes no KEV flag.

A KEV listing forces risk_level='urgent', and 'urgent' is what keeps auto risk
acceptance away from a finding. ingest_kev_file() used to read `{}`, an empty
list or a truncated download as "every CVE left the catalog" and clear every
flag, then rescore the findings: one bad response from the feed URL (or an
internal mirror in an air-gapped install) could make KEV-listed findings
eligible for auto risk acceptance.
"""
import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

LISTED = [f"CVE-2024-{n:05d}" for n in range(1, 301)]   # 300 listed CVEs


def _catalog(cves, **extra):
    return json.dumps({"catalogVersion": extra.pop("version", "2026.09.28"),
                       "vulnerabilities": [{"cveID": c, "dateAdded": "2024-01-01"} for c in cves],
                       **extra}).encode()


class KevCatalogFailClosedTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        from models import db
        self.db = db
        from services.vuln_intel_service import ingest_kev_file
        result = ingest_kev_file(_catalog(LISTED), db.session, mode="manual")
        self.assertNotIn("rejected", result)
        self.assertEqual(self._listed_count(), 300)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _listed_count(self):
        from models.native import NativeVulnIntel
        self.db.session.expire_all()
        return self.db.session.query(NativeVulnIntel).filter(NativeVulnIntel.kev_listed.is_(True)).count()

    def _ingest(self, payload):
        from services.vuln_intel_service import ingest_kev_file
        with patch("services.vuln_intel_service._recompute_findings_for_cves") as recompute:
            result = ingest_kev_file(payload, self.db.session, mode="auto")
        return result, recompute

    def test_files_that_are_not_a_catalog_change_nothing(self):
        cases = {
            "empty object": b"{}",
            "error body": json.dumps({"error": "rate limited"}).encode(),
            "list instead of object": b"[]",
            "vulnerabilities is not a list": json.dumps({"vulnerabilities": {"cveID": "CVE-2024-00001"}}).encode(),
            "empty catalog": json.dumps({"vulnerabilities": []}).encode(),
            "entries without cveID": json.dumps({"vulnerabilities": [{"dateAdded": "2024-01-01"}]}).encode(),
            "not JSON": b"<html>proxy login</html>",
        }
        for name, payload in cases.items():
            with self.subTest(name):
                result, recompute = self._ingest(payload)
                self.assertTrue(result.get("rejected"), result)
                self.assertEqual(self._listed_count(), 300)
                recompute.assert_not_called()

    def test_a_truncated_catalog_is_rejected(self):
        # 200 of 300 kept: 100 would be unlisted, more than max(25, 10% of 300 = 30).
        result, recompute = self._ingest(_catalog(LISTED[:200]))
        self.assertIn("would unlist 100 of 300", result["rejected"])
        self.assertEqual(self._listed_count(), 300)
        recompute.assert_not_called()

    def test_a_normal_release_still_unlists_and_adds(self):
        # CISA removes a handful: 3 dropped, 2 new.
        new = ["CVE-2026-90001", "CVE-2026-90002"]
        result, recompute = self._ingest(_catalog(LISTED[3:] + new))
        self.assertNotIn("rejected", result)
        self.assertEqual(self._listed_count(), 299)
        from models.native import NativeVulnIntel
        self.assertFalse(self.db.session.get(NativeVulnIntel, LISTED[0]).kev_listed)
        self.assertTrue(self.db.session.get(NativeVulnIntel, new[0]).kev_listed)
        recompute.assert_called_once()

    def test_the_limit_is_the_larger_of_the_two_bounds(self):
        # Exactly 30 unlisted (10% of 300) is allowed; 31 is not.
        result, _ = self._ingest(_catalog(LISTED[30:]))
        self.assertNotIn("rejected", result)
        self.assertEqual(self._listed_count(), 270)
        result, _ = self._ingest(_catalog(LISTED[30:][:270 - 28]))   # 28 more of 270 (limit 27)
        self.assertIn("rejected", result)
        self.assertEqual(self._listed_count(), 270)

    def test_the_scheduled_fetch_raises_and_does_not_record_the_catalog_version(self):
        from services.vuln_intel_service import KevCatalogRejected, fetch_and_ingest_kev
        settings = MagicMock()
        settings.get.side_effect = lambda key, default=None: {"VULN_INTEL_KEV_URL": "https://kev.invalid/feed.json"}.get(key)
        settings.get_strict.side_effect = settings.get.side_effect
        resp = MagicMock(content=json.dumps({"catalogVersion": "2099.01.01", "vulnerabilities": []}).encode())
        resp.raise_for_status.return_value = None
        with patch("requests.get", return_value=resp):
            with self.assertRaises(KevCatalogRejected):
                fetch_and_ingest_kev(self.db.session, settings)
        settings.set.assert_not_called()
        self.assertEqual(self._listed_count(), 300)

    def test_a_manual_upload_of_a_bad_file_says_so_and_changes_nothing(self):
        from io import BytesIO
        from models import User
        admin = User(id="kev-admin", name="KEV Admin", email="kev-admin@example.com")
        admin.role = "admin"
        self.db.session.add(admin)
        self.db.session.commit()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess["_user_id"] = admin.id
            sess["_fresh"] = True
        resp = client.post("/config/vuln-intel", data={
            "action": "upload_kev", "kev_file": (BytesIO(b"{}"), "known_exploited_vulnerabilities.json"),
        }, content_type="multipart/form-data", follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("KEV file rejected", resp.get_data(as_text=True))
        self.assertEqual(self._listed_count(), 300)


if __name__ == "__main__":
    unittest.main()
