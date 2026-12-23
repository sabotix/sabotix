"""SEC-07 (e): a failed registry check says what went wrong, never the exception's own text.

`services/registry_clients.py` returned ``error=str(e)`` (public PyPI/npm/Maven/NuGet) and
``f"... request failed: {exc}"`` (private registries). The admin's "Test" button on the package registry page flashes
that error, and it also reaches the audit log and the no-fix evidence. `requests` exception text carries the full URL,
which for a private registry may hold credentials, and library internals.

Now every failure is mapped to a fixed message that still tells an admin which of these went wrong: timeout, DNS,
connection refused, TLS verification, HTTP status (401/403 credentials rejected, 404 package or path not found, 5xx),
an unreadable response. The full exception goes to the log with a correlation ID, and the result carries the ID so
the flash can show it.
"""
import os
import re
import socket
import sys
import unittest
from unittest.mock import patch

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

SECRET = "hunter2-secret"
SECRET_URL = f"https://svc-bot:{SECRET}@nexus.internal.example/repository/pypi/simple/requests/"
CID = re.compile(r"^[0-9a-f]{12}$")
BASE = "https://nexus.internal.example/repository/x/"


def _checkers():
    from services import registry_clients as rc
    return {
        'check_pypi': lambda: rc.check_pypi('requests', '1.0.0'),
        'check_npm': lambda: rc.check_npm('left-pad', '1.0.0'),
        'check_maven': lambda: rc.check_maven('org.example', 'lib', '1.0.0'),
        'check_nuget': lambda: rc.check_nuget('Newtonsoft.Json', '1.0.0'),
        'check_pypi_simple': lambda: rc.check_pypi_simple(BASE, 'requests', '1.0.0'),
        'check_npm_registry': lambda: rc.check_npm_registry(BASE, 'left-pad', '1.0.0'),
        'check_maven_repository': lambda: rc.check_maven_repository(BASE, 'org.example', 'lib', '1.0.0'),
        'check_nuget_v3': lambda: rc.check_nuget_v3(BASE + 'index.json', 'Newtonsoft.Json', '1.0.0'),
    }


def _response(status, content=b'', url=SECRET_URL):
    response = requests.models.Response()
    response.status_code = status
    response._content = content
    response.url = url
    return response


def _dns_error():
    error = requests.ConnectionError(f"HTTPSConnectionPool: Max retries exceeded with url: {SECRET_URL}")
    error.__cause__ = socket.gaierror(8, 'nodename nor servname provided, or not known')
    return error


class RegistryClientErrorTextTest(unittest.TestCase):

    def _run(self, name, call, **patch_kwargs):
        with patch('services.registry_clients.requests.get', **patch_kwargs), \
                self.assertLogs('services.registry_clients', level='WARNING') as logs:
            result = call()
        return result, '\n'.join(logs.output)

    def _assert_mapped(self, name, result, logs, code, fragment, exception_carries_secret=True):
        self.assertFalse(result.ok, name)
        self.assertEqual(result.error_code, code, f'{name}: {result.error}')
        self.assertIn(fragment, result.error, name)
        self.assertNotIn(SECRET, result.error, name)
        self.assertNotIn('nexus.internal.example', result.error, name)
        self.assertRegex(result.correlation_id or '', CID, name)
        self.assertIn(result.correlation_id, logs, name)
        if exception_carries_secret:
            self.assertIn(SECRET, logs, f'{name}: the full exception belongs in the log')

    def test_a_secret_in_the_exception_text_never_reaches_the_result(self):
        refused = requests.ConnectionError(
            f"HTTPSConnectionPool(host='nexus.internal.example', port=443): Max retries exceeded with url: "
            f"{SECRET_URL} (Caused by NewConnectionError('Failed to establish a new connection: "
            f"[Errno 61] Connection refused'))")
        for name, call in _checkers().items():
            with self.subTest(checker=name):
                result, logs = self._run(name, call, side_effect=refused)
                self._assert_mapped(name, result, logs, 'connection', 'connection refused or host unreachable')

    def test_each_failure_keeps_its_diagnosis(self):
        cases = [
            ('timeout', requests.Timeout(f"Read timed out. (read timeout=10) {SECRET_URL}"), 'did not answer in time'),
            ('tls', requests.exceptions.SSLError(f"certificate verify failed for {SECRET_URL}"),
             'TLS certificate verification failed'),
            ('dns', _dns_error(), 'host name could not be resolved'),
        ]
        for name, call in _checkers().items():
            for code, exc, fragment in cases:
                with self.subTest(checker=name, failure=code):
                    result, logs = self._run(name, call, side_effect=exc)
                    self._assert_mapped(name, result, logs, code, fragment)

    def test_http_status_is_named(self):
        cases = [(401, 'auth', 'rejected the credentials (HTTP 401)'),
                 (403, 'auth', 'rejected the credentials (HTTP 403)'),
                 (404, 'not_found', 'Package or path not found'),
                 (503, 'http_error', 'server error (HTTP 503)'),
                 (418, 'http_error', 'returned HTTP 418')]
        for name, call in _checkers().items():
            for status, code, fragment in cases:
                with self.subTest(checker=name, status=status):
                    with patch('services.registry_clients.requests.get', return_value=_response(status)):
                        result = call()
                    self.assertFalse(result.ok)
                    self.assertEqual(result.error_code, code, f'{name}: {result.error}')
                    self.assertIn(fragment, result.error)
                    self.assertNotIn(SECRET, result.error)

    def test_an_unreadable_response_is_named(self):
        for name in ('check_pypi', 'check_npm', 'check_maven'):
            call = _checkers()[name]
            with self.subTest(checker=name):
                result, logs = self._run(name, call,
                                         return_value=_response(200, f'<not {SECRET} json'.encode()))
                # The secret is in the response body here, not in the parser's exception text.
                self._assert_mapped(name, result, logs, 'invalid_metadata', 'could not be read',
                                    exception_carries_secret=False)


class RegistryTestButtonTest(unittest.TestCase):
    """The admin's "Test" button: the flash names the failure and a reference, never the exception text."""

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
            admin = User(id="admin_sec07e", name="Admin SEC07e", email="admin_sec07e@test.com")
            admin.role = "admin"
            db.session.add(admin)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = "admin_sec07e"
            sess["_fresh"] = True
            sess.pop("_flashes", None)

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return " ".join(message for _category, message in sess.pop("_flashes", []))

    def test_the_flash_names_the_failure_and_a_reference(self):
        with patch("services.package_registry_service._resolved_addresses_are_safe", return_value=True):
            self.client.post("/config/package-registries/save", data={
                "name": "Internal npm SEC07e", "ecosystem": "npm", "protocol": "npm_registry",
                "base_url": "https://nexus.internal.example/repository/npm/", "auth_type": "none",
                "timeout_seconds": "10", "enabled": "1"})
        self._flashes()
        with self.app.app_context():
            from models.native import NativePackageRegistry
            from models import db
            profile_id = db.session.query(NativePackageRegistry.id).filter_by(name="Internal npm SEC07e").scalar()
            db.session.remove()
        self.assertIsNotNone(profile_id)
        refused = requests.ConnectionError(f"Max retries exceeded with url: {SECRET_URL} (Connection refused)")
        with patch("services.registry_clients.requests.get", side_effect=refused), \
                self.assertLogs("services.registry_clients", level="WARNING") as logs:
            res = self.client.post(f"/config/package-registries/{profile_id}/test",
                                   data={"package_name": "left-pad", "installed_version": "1.0.0"})
        self.assertEqual(res.status_code, 302)
        flashed = self._flashes()
        self.assertIn("Registry test failed: Could not connect to npm registry", flashed)
        self.assertNotIn(SECRET, flashed)
        reference = re.search(r"reference ([0-9a-f]{12})", flashed)
        self.assertIsNotNone(reference, flashed)
        self.assertIn(reference.group(1), "\n".join(logs.output))


if __name__ == "__main__":
    unittest.main()
