"""SEC-07 (b): a flash names what failed, never the exception's own text.

Fortify 232406 (`routes/config.py`, registry profile save) flashed
``f"Failed to save registry profile: {exc}"`` for any ``ValueError`` raised in
the block. Only one of them was ours; any other -- from the database layer, a
library, a helper -- put its text in front of the admin. The admin-written
message now travels as ``AdminInputError`` and is the only text flashed; every
other exception gets the generic message and a correlation ID, with its text in
the log (the SEC-01 contract).

The same ``except Exception: flash(f"...{e}")`` shape existed on other admin
pages; each case below raises an exception whose text must not escape.
"""
import io
import os
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

SECRET = "SELECT password_hash FROM secret_table WHERE id = 42 -- /srv/app/internal.py"
CID = re.compile(r"\b[0-9a-f]{12}\b")


class FlashExceptionTextTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.app.config["CACHE"] = None
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from models import db, User
            db.create_all()
            admin = User(id="admin_sec07", name="Admin SEC07", email="admin_sec07@test.com")
            admin.role = "admin"
            db.session.add(admin)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = "admin_sec07"
            sess["_fresh"] = True
            sess.pop("_flashes", None)

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return " ".join(message for _category, message in sess.pop("_flashes", []))

    def _assert_hidden(self, flashed, logs, expected):
        self.assertIn(expected, flashed)
        self.assertNotIn("secret_table", flashed)
        cid = CID.search(flashed)
        self.assertIsNotNone(cid, flashed)
        self.assertIn(cid.group(0), "\n".join(logs.output))

    # --- 232406: the registry profile save ------------------------------------

    def _save_registry(self, **extra):
        data = {"name": "Internal npm SEC07", "ecosystem": "npm", "protocol": "npm_registry",
                "base_url": "https://nexus.example/repository/npm/", "auth_type": "none",
                "timeout_seconds": "10", "enabled": "1"}
        data.update(extra)
        with patch("services.package_registry_service._resolved_addresses_are_safe", return_value=True):
            return self.client.post("/config/package-registries/save", data=data)

    def test_registry_save_hides_a_value_error_raised_elsewhere_in_the_block(self):
        with patch("services.package_registry_service.bump_routing_revision",
                   side_effect=ValueError(SECRET)), \
                self.assertLogs("utils.errors", level="ERROR") as logs:
            res = self._save_registry(name="Registry SEC07 value error")
        self.assertEqual(res.status_code, 302)
        self._assert_hidden(self._flashes(), logs, "Failed to save registry profile.")

    def test_registry_save_still_shows_its_own_message(self):
        res = self._save_registry(name="Registry SEC07 no credential", auth_type="bearer")
        self.assertEqual(res.status_code, 302)
        self.assertIn("Failed to save registry profile: A credential is required for the selected "
                      "authentication type.", self._flashes())

    # --- the same shape on other admin pages ----------------------------------

    def test_api_token_creation_hides_the_exception(self):
        with patch("services.api_token_service.generate_api_token", side_effect=RuntimeError(SECRET)), \
                self.assertLogs("utils.errors", level="ERROR") as logs:
            # TOK-01: a token needs projects, products or all projects before it is created.
            res = self.client.post("/config/api-tokens/create", data={"name": "t", "scopes": "read",
                                                                      "all_projects": "1"})
        self.assertEqual(res.status_code, 302)
        self._assert_hidden(self._flashes(), logs, "Error creating API token.")

    def test_epss_upload_hides_the_exception(self):
        with patch("services.vuln_intel_service.ingest_epss_file", side_effect=RuntimeError(SECRET)), \
                self.assertLogs("utils.errors", level="ERROR") as logs:
            res = self.client.post("/config/vuln-intel", data={
                "action": "upload_epss", "epss_file": (io.BytesIO(b"cve,epss\n"), "epss.csv")},
                content_type="multipart/form-data")
        self.assertEqual(res.status_code, 302)
        self._assert_hidden(self._flashes(), logs, "Failed to ingest EPSS file.")

    def test_epss_upload_failure_names_the_expected_file(self):
        with patch("services.vuln_intel_service.ingest_epss_file", side_effect=RuntimeError(SECRET)), \
                self.assertLogs("utils.errors", level="ERROR"):
            self.client.post("/config/vuln-intel", data={
                "action": "upload_epss", "epss_file": (io.BytesIO(b"cve,epss\n"), "epss.csv")},
                content_type="multipart/form-data")
        self.assertIn("'cve,epss,percentile'", self._flashes())

    def test_a_wrong_epss_file_says_nothing_was_read_and_what_is_expected(self):
        res = self.client.post("/config/vuln-intel", data={
            "action": "upload_epss", "epss_file": (io.BytesIO(b"hello,world\nfoo,bar\n"), "wrong.csv")},
            content_type="multipart/form-data")
        self.assertEqual(res.status_code, 302)
        flashed = self._flashes()
        self.assertIn("No EPSS rows were read from the file.", flashed)
        self.assertIn("'cve,epss,percentile'", flashed)
        self.assertNotIn("EPSS data ingested", flashed)

    def test_a_wrong_advisory_file_says_nothing_was_read_and_what_is_expected(self):
        # The advisory upload moved to the Advisory tab (2026-09-30).
        res = self.client.post("/config/advisory/data", data={
            "action": "upload_advisory", "advisory_file": (io.BytesIO(b"not json"), "wrong.json")},
            content_type="multipart/form-data")
        self.assertEqual(res.status_code, 302)
        flashed = self._flashes()
        self.assertIn("No OSV/Advisory package mappings were read from the file.", flashed)
        self.assertIn("all.zip", flashed)

    def test_kev_rejection_names_the_expected_file(self):
        res = self.client.post("/config/vuln-intel", data={
            "action": "upload_kev", "kev_file": (io.BytesIO(b'{"title": "not a catalog"}'), "kev.json")},
            content_type="multipart/form-data")
        self.assertEqual(res.status_code, 302)
        flashed = self._flashes()
        self.assertIn("KEV file rejected", flashed)
        # The rejection reason already says what is missing; the hint says what the right file is.
        self.assertIn("whose entries carry 'cveID'", flashed)

    def test_epss_fetch_keeps_its_hint_but_not_the_exception(self):
        with patch("services.vuln_intel_service.fetch_and_ingest_epss", side_effect=RuntimeError(SECRET)), \
                self.assertLogs("utils.errors", level="ERROR") as logs:
            res = self.client.post("/config/vuln-intel", data={"action": "fetch_now_epss"})
        self.assertEqual(res.status_code, 302)
        self._assert_hidden(self._flashes(), logs,
                            "check outbound internet access to epss.empiricalsecurity.com")

    def _adopt(self):
        from services.scan_stream_service import StreamKey
        return self.client.post("/config/scan-streams/adopt", data={
            "source_token": StreamKey(1, 1, "a", None, None).to_token(),
            "target_token": StreamKey(1, 1, "b", None, None).to_token()})

    def test_stream_adoption_hides_a_value_error_that_is_not_its_own(self):
        with patch("services.scan_stream_service.adopt_scan_stream", side_effect=ValueError(SECRET)):
            res = self._adopt()
        self.assertEqual(res.status_code, 302)
        flashed = self._flashes()
        self.assertIn("The adoption could not be completed", flashed)
        self.assertNotIn("secret_table", flashed)

    def test_stream_adoption_still_shows_its_own_refusal(self):
        res = self.client.post("/config/scan-streams/adopt",
                               data={"source_token": "not-a-token", "target_token": "x"})
        self.assertEqual(res.status_code, 302)
        self.assertIn("Invalid stream identifier.", self._flashes())

    def test_branding_logo_upload_hides_an_unexpected_exception(self):
        with patch("services.branding_service.BrandingService.save_logo", side_effect=RuntimeError(SECRET)), \
                self.assertLogs("utils.errors", level="ERROR") as logs:
            res = self.client.post("/config/branding/upload-logo", data={
                "logo_file": (io.BytesIO(b"\x89PNG"), "logo.png")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 302)
        self._assert_hidden(self._flashes(), logs, "Failed to upload logo.")


if __name__ == "__main__":
    unittest.main()
