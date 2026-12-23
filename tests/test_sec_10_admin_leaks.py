"""SEC-10 (A, 10, 8): admin endpoints that returned or audited an exception's text.

(A) The SMTP connection test keeps its diagnostic JSON on purpose (SEC-07 b), but the same text went into the audit
detail, which the audit log shows and the SIEM receives; the row now names the exception class and a reference.
(10) The parser test endpoint returned ``str(e)`` for anything; a ``ParseError`` about the admin's own sample stays
visible, anything else (a database error included) gets a reference. (8) The Keycloak role sync's error is flashed on
the users page.
"""
import io
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs


class AdminLeakTest(unittest.TestCase):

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
            from models.native import NativeParserDefinition
            db.create_all()
            admin = User(id="admin_sec10", name="Admin SEC10", email="admin_sec10@test.com")
            admin.role = "admin"
            target = User(id="target_sec10", name="Target SEC10", email="target_sec10@test.com")
            target.role = "user"
            parser = NativeParserDefinition(name="SEC10 sample parser", file_format="json",
                                            findings_path="$.items", field_mappings={"title": "$.name"})
            db.session.add_all([admin, target, parser])
            db.session.commit()
            cls.parser_id = parser.id
            db.session.remove()

    def setUp(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = "admin_sec10"
            sess["_fresh"] = True
            sess.pop("_flashes", None)

    def _audit_detail(self, action):
        from models import db
        from models.dashboard import AuditLog
        with self.app.app_context():
            row = (db.session.query(AuditLog).filter_by(action=action)
                   .order_by(AuditLog.id.desc()).first())
            detail = row.detail if row else None
            db.session.remove()
        return detail

    # -- A: the SMTP test's audit row -------------------------------------------

    def test_a_failed_smtp_test_audits_the_class_and_a_reference_only(self):
        with patch("services.email_service.send_with_timeout",   # every Flask-Mail send (BUG-08)
                   side_effect=ConnectionRefusedError(f"smtp.internal:587 refused for {FAKE_SECRET}")), \
             captured_logs() as logs:
            res = self.client.post("/config/test/smtp", json={"MAIL_SERVER": "smtp.internal"})
        # The JSON diagnostic is the point of a connection test and stays (SEC-07 b).
        self.assertFalse(res.get_json()["success"])
        detail = self._audit_detail("smtp_test")
        assert_hidden(self, detail, logs, contains="ConnectionRefusedError")

    # -- 10: the parser test endpoint -------------------------------------------

    def _test_parser(self, exc):
        with patch("services.parsers.universal.UniversalParser.parse", side_effect=exc), captured_logs() as logs:
            res = self.client.post(f"/config/parsers/{self.parser_id}/test",
                                   data={"sample_file": (io.BytesIO(b'{"items": []}'), "sample.json")},
                                   content_type="multipart/form-data")
        return res, logs

    def test_a_parser_test_that_fails_elsewhere_returns_a_reference(self):
        res, logs = self._test_parser(RuntimeError(f"SELECT * FROM n_parser_definition -- {FAKE_SECRET}"))
        self.assertEqual(res.status_code, 500)
        self.assertNotIn(FAKE_SECRET, res.get_data(as_text=True))
        assert_hidden(self, res.get_json()["error"], logs)

    def test_a_parse_error_in_the_sample_is_still_shown(self):
        from services.parsers import ParseError
        res, _ = self._test_parser(ParseError("payload is not valid json: Expecting value: line 1 column 1"))
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "payload is not valid json: Expecting value: line 1 column 1")

    # -- 8: the Keycloak role sync ------------------------------------------------

    def test_a_failed_keycloak_sync_is_flashed_with_a_reference(self):
        with patch("services.keycloak_service.KeycloakService._resolve_keycloak_id",
                   side_effect=RuntimeError(f"https://keycloak.internal/admin?secret={FAKE_SECRET}")), \
             captured_logs() as logs:
            self.client.post("/config/users/target_sec10/role", data={"role": "po"})
        with self.client.session_transaction() as sess:
            flashed = " ".join(message for _category, message in sess.pop("_flashes", []))
        assert_hidden(self, flashed, logs, contains="Keycloak sync failed")


if __name__ == "__main__":
    unittest.main()
