"""SEC-01: an unexpected exception's text stays in the log, never in the response.

Fortify's System Information Leak findings that were real: `except Exception`
branches that returned `str(e)` to the client -- the v1 API, the v2 scan
trigger, the runner's report callback -- and the flashes on the scan form and
the registry profile save. A SQLAlchemy error carries the SQL and its
parameters; on the registry save that includes the credential being stored. The client now gets a
generic message with a correlation ID; the log carries the text under the same
ID. Each case raises an exception whose text must not escape.
"""
import json
import os
import re
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

SECRET = "SELECT password_hash FROM secret_table WHERE id = 42 -- /srv/app/internal.py"
BOOM = RuntimeError(SECRET)
CID = re.compile(r"\b[0-9a-f]{12}\b")


class ErrorResponsesTest(unittest.TestCase):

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
            from models.native import NativeProduct, NativeProject, NativeEngagement, NativeEnvironment
            from services.api_token_service import generate_api_token
            db.create_all()
            admin = User(id="admin_sec01e", name="Admin SEC01E", email="admin_sec01e@test.com")
            admin.role = "admin"
            db.session.add(admin)
            pt = NativeProduct(name="Type SEC01E")
            db.session.add(pt)
            db.session.flush()
            prod = NativeProject(name="p-sec01e", prod_type_id=pt.id)
            db.session.add(prod)
            db.session.flush()
            eng = NativeEngagement(name="e-sec01e", product_id=prod.id)
            db.session.add(eng)
            db.session.flush()
            env = NativeEnvironment(name="Development", project_id=eng.id, product_id=prod.id)
            db.session.add(env)
            db.session.commit()
            cls.environment_id = env.id
            _, cls.scan_token = generate_api_token("sec01-scan", scopes="scan", project_ids=[prod.id])  # TOK-01
            db.session.remove()

    def setUp(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = "admin_sec01e"
            sess["_fresh"] = True

    def _assert_hidden(self, res, logs, status=500):
        self.assertEqual(res.status_code, status)
        text = res.get_data(as_text=True)
        self.assertNotIn("secret_table", text)
        self.assertNotIn("/srv/app", text)
        body = json.loads(text)
        cid = body["correlation_id"]
        self.assertRegex(cid, r"^[0-9a-f]{12}$")
        self.assertIn(cid, body["detail"])
        joined = "\n".join(logs.output)
        self.assertIn(cid, joined)
        self.assertIn("secret_table", joined)  # the text is not lost, it is logged
        return body

    def test_v1_products_hides_the_exception(self):
        with patch("routes.dashboard.get_cached_products", side_effect=BOOM), \
                self.assertLogs("utils.errors", level="ERROR") as logs:
            body = self._assert_hidden(self.client.get("/api/v1/products"), logs)
        self.assertEqual(body["error"], body["detail"])  # v1 clients read `error`

    def test_v1_orphaned_findings_hides_the_exception(self):
        with patch("services.risk_approval_service.find_orphaned_risk_accepted_findings", side_effect=BOOM), \
                self.assertLogs("utils.errors", level="ERROR") as logs:
            self._assert_hidden(self.client.get("/api/v1/findings/orphaned-risk-accepted"), logs)

    def test_v2_scan_trigger_hides_the_exception(self):
        with patch("services.manual_scan_scm_service.prepare_and_enqueue", side_effect=BOOM), \
                self.assertLogs("utils.errors", level="ERROR") as logs:
            res = self.client.post("/api/v2/manual-scans/",
                                   json={"environment_id": self.environment_id, "ref": "main"},
                                   headers={"Authorization": f"Token {self.scan_token}"})
            self._assert_hidden(res, logs)

    def test_runner_callback_hides_the_exception_and_stays_retryable(self):
        from types import SimpleNamespace
        with patch("services.manual_scan_service.resolve_callback_credential",
                   return_value=SimpleNamespace(job_id=7)), \
                patch("services.manual_scan_callback_service.ingest_report", side_effect=BOOM), \
                self.assertLogs("utils.errors", level="ERROR") as logs:
            res = self.client.post("/api/manual-scans/7/tasks/3/reports",
                                   data={"report_kind": "trivy", "attempt": "1"},
                                   headers={"Authorization": "Bearer job-credential"})
            self._assert_hidden(res, logs, status=500)  # 5xx: the uploader retries

    def test_scan_form_flash_hides_the_exception(self):
        with patch("services.manual_scan_scm_service.prepare_and_enqueue", side_effect=BOOM), \
                self.assertLogs("utils.errors", level="ERROR") as logs:
            res = self.client.post("/scans/run", data={"environment_id": str(self.environment_id), "ref": "main"})
        self.assertEqual(res.status_code, 302)
        with self.client.session_transaction() as sess:
            flashes = [message for _category, message in sess.get("_flashes", [])]
        flashed = " ".join(flashes)
        self.assertIn("Could not queue the scan.", flashed)
        self.assertNotIn("secret_table", flashed)
        cid = CID.search(flashed).group(0)
        self.assertIn(cid, "\n".join(logs.output))

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return " ".join(message for _category, message in sess.pop("_flashes", []))

    def _save_registry(self, **extra):
        data = {"name": "Internal npm SEC01E", "ecosystem": "npm", "protocol": "npm_registry",
                "base_url": "https://nexus.example/repository/npm/", "auth_type": "none",
                "timeout_seconds": "10", "enabled": "1"}
        data.update(extra)
        with patch("services.package_registry_service._resolved_addresses_are_safe", return_value=True):
            return self.client.post("/config/package-registries/save", data=data)

    def test_registry_save_flash_hides_a_database_error(self):
        with patch("services.package_registry_service.bump_routing_revision", side_effect=BOOM), \
                self.assertLogs("utils.errors", level="ERROR") as logs:
            res = self._save_registry(name="Registry SEC01E db error")
        self.assertEqual(res.status_code, 302)
        flashed = self._flashes()
        self.assertIn("Failed to save registry profile.", flashed)
        self.assertNotIn("secret_table", flashed)
        self.assertIn(CID.search(flashed).group(0), "\n".join(logs.output))

    def test_registry_save_keeps_its_own_validation_message(self):
        res = self._save_registry(name="Registry SEC01E no credential", auth_type="bearer")
        self.assertEqual(res.status_code, 302)
        self.assertIn("A credential is required for the selected authentication type.", self._flashes())


if __name__ == "__main__":
    unittest.main()
