"""The 0.8.2 release security review's five small findings, each with the test that failed before its fix.

1. An issue link in a flash message went through `escape()` only: a tracker answering `javascript:...` as its issue
   address got a working link in the page. It goes through `safe_href` now.
2. The OIDC callback kept the session id it was handed: a session id planted before sign-in stayed valid after it
   (session fixation). The server-side session is regenerated just before `login_user`.
3. The Jira and Azure DevOps adapters used `urllib.request.urlopen`, whose redirect handler copies `Authorization`
   to whatever host a 3xx names. They refuse every redirect now.
4. `GITLAB_URL` and `JIRA_URL` were saved from the Settings page without the address check a saved connection
   passes. (The SCM Integration tab and their field are gone; the form
   cannot write them at all.)
5. `advisory_nvd_cve_upload` passed the user's name positionally as `username`.

Nothing here leaves the machine: the trackers are local fakes on loopback, DNS is a stub.
"""
import ast
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests.test_intg_02_create_claim import _CreateCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# -- 1. issue links in flash messages ---------------------------------------------------------------------------------

class FlashIssueLinkTest(_CreateCase):

    def flash_for(self, status, url):
        from services import issue_creation_service as creation
        fid = self.finding()
        outcome = creation.CreateOutcome(status=status, result={'number': '7', 'url': url})
        client = self.client()
        with patch('services.issue_creation_service.create_issue_for_finding', return_value=outcome):
            response = client.post(f'/finding/{fid}/issue', data={
                'tracker_type': 'gitlab', 'project_path': 'g/p', 'title': 'T', 'description': 'B'})
        self.assertEqual(response.status_code, 302)
        return self.flashes(client)[0][1]

    def test_a_javascript_address_from_the_tracker_renders_as_a_hash(self):
        from services import issue_creation_service as creation
        for status in (creation.CREATED, creation.RECOVERED, creation.ALREADY_LINKED, creation.ORPHANED):
            with self.subTest(status=status):
                self.db.session.rollback()
                message = self.flash_for(status, 'javascript:alert(1)')
                self.assertIn("href='#'", message)
                self.assertNotIn('javascript', message)

    def test_a_normal_https_address_is_unchanged(self):
        from services import issue_creation_service as creation
        url = 'https://gitlab.example/g/p/-/issues/7'
        for status in (creation.CREATED, creation.RECOVERED, creation.ALREADY_LINKED, creation.ORPHANED):
            with self.subTest(status=status):
                message = self.flash_for(status, url)
                self.assertIn(f"href='{url}'", message)
                self.assertIn('#7', message)

    def test_a_quote_in_the_address_cannot_leave_the_attribute(self):
        from services import issue_creation_service as creation
        message = self.flash_for(creation.CREATED, "https://x.example/' onmouseover='alert(1)")
        self.assertNotIn("' onmouseover='", message)


# -- 2. session id rotation at sign-in -------------------------------------------------------------------------------

class SessionRotationTest(unittest.TestCase):
    """The real Flask-Session interface (cachelib file store), so `regenerate` is the library's own."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.store_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.store_dir.cleanup)
        from cachelib import FileSystemCache
        from flask_session.cachelib import CacheLibSessionInterface
        self.app.session_interface = CacheLibSessionInterface(
            self.app, client=FileSystemCache(self.store_dir.name), key_prefix='sec082:')
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        self.oauth = MagicMock()
        patcher = patch("routes.auth.oauth", self.oauth)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def test_the_session_id_changes_at_sign_in_and_next_still_works(self):
        self.oauth.keycloak.authorize_access_token.return_value = {
            "id_token": "fake-id-token",
            "userinfo": {"sub": "kc-fixation", "preferred_username": "fix", "email": "fix@example.com",
                         "name": "Fixation Tester", "groups": []}}
        with self.client.session_transaction() as sess:
            sess['next_url'] = '/findings'
            sess['planted'] = 'attacker-chosen'
            before = sess.sid

        response = self.client.get('/auth/callback')

        self.assertEqual(response.status_code, 302)
        self.assertEqual(urlsplit_path(response.headers['Location']), '/findings')
        with self.client.session_transaction() as sess:
            after = sess.sid
            self.assertNotEqual(before, after, 'the session id is rotated at sign-in')
            self.assertTrue(sess.get('_user_id'), 'the user is signed in')
            self.assertEqual(sess.get('id_token'), 'fake-id-token')
            self.assertNotIn('planted', sess, 'what the old session held is not carried into the signed-in one')
        # The old id is dead in the store: whoever knew it gets an empty session.
        interface = self.app.session_interface
        self.assertIsNone(interface.cache.get(interface._get_store_id(before)))


def urlsplit_path(location):
    from urllib.parse import urlsplit
    return urlsplit(location).path


# -- 3. the legacy adapters do not follow a redirect with the credential ----------------------------------------------

class _Recorder(http.server.BaseHTTPRequestHandler):
    def _answer(self):
        self.server.requests.append({'path': self.path, 'authorization': self.headers.get('Authorization')})
        if self.server.redirect_to:
            self.send_response(302)
            self.send_header('Location', self.server.redirect_to)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        body = json.dumps({'ok': True}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = _answer

    def log_message(self, *args):
        pass


def _serve(redirect_to=None):
    server = http.server.HTTPServer(('127.0.0.1', 0), _Recorder)
    server.requests = []
    server.redirect_to = redirect_to
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class _Settings:
    def __init__(self, values):
        self.values = values

    def get(self, key, default=None):
        return self.values.get(key, default)


class RedirectRefusedTest(unittest.TestCase):

    def setUp(self):
        self.target = _serve()
        self.origin = _serve(redirect_to=f'http://127.0.0.1:{self.target.server_port}/stolen')
        for server in (self.target, self.origin):
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)

    def assert_not_followed(self, status, body):
        self.assertIsNone(status, 'a redirect is a failure, not an answer')
        self.assertEqual(len(self.origin.requests), 1)
        self.assertEqual(self.target.requests, [], 'the redirect target never received a request')
        self.assertIn('redirect', str(body).lower())

    def test_jira_does_not_follow_a_redirect(self):
        from services.issue_tracker.jira import JiraTrackerService
        tracker = JiraTrackerService(settings_service=_Settings({
            'JIRA_URL': f'http://127.0.0.1:{self.origin.server_port}', 'JIRA_EMAIL': 'bot@example.com',
            'JIRA_API_TOKEN': 'jira-secret'}))
        # INTG-05 part C: the legacy JIRA_URL request is `_legacy_send` (the API version lives in the address now).
        answer = tracker._legacy_send('GET', '/myself', 'SEC', 'SEC_082_TEST')
        self.assertIsNotNone(answer.failure, 'a redirect is a failure, not an answer')
        self.assertEqual(len(self.origin.requests), 1)
        self.assertEqual(self.target.requests, [], 'the redirect target never received a request')
        self.assertIn('redirect', str(answer.failure).lower())

    def test_azure_devops_does_not_follow_a_redirect(self):
        from services.issue_tracker.azure_devops import AzureDevOpsTrackerService
        tracker = AzureDevOpsTrackerService(settings_service=_Settings({'AZURE_DEVOPS_TOKEN': 'ado-secret'}))
        status, body, _headers = tracker._send('GET', f'http://127.0.0.1:{self.origin.server_port}/_apis/x')
        self.assert_not_followed(status, body)

    def test_the_failure_a_caller_sees_says_what_happened_and_holds_no_address_or_credential(self):
        from services.issue_tracker.jira import JiraTrackerService
        tracker = JiraTrackerService(settings_service=_Settings({
            'JIRA_URL': f'http://127.0.0.1:{self.origin.server_port}', 'JIRA_EMAIL': 'bot@example.com',
            'JIRA_API_TOKEN': 'jira-secret'}))
        with self.assertLogs('services.issue_tracker.no_redirect', level='WARNING'):
            ok, result = tracker.create_issue('SEC', 'T', 'B')
        self.assertFalse(ok)
        sentence = str(result['error'])
        self.assertIn('redirect', sentence.lower())
        self.assertIn('Jira', sentence)
        self.assertNotIn(str(self.target.server_port), sentence)
        self.assertNotIn('jira-secret', sentence)
        self.assertEqual(self.target.requests, [])

    def test_an_ordinary_answer_still_comes_through(self):
        from services.issue_tracker.jira import JiraTrackerService
        plain = _serve()
        self.addCleanup(plain.server_close)
        self.addCleanup(plain.shutdown)
        tracker = JiraTrackerService(settings_service=_Settings({
            'JIRA_URL': f'http://127.0.0.1:{plain.server_port}', 'JIRA_EMAIL': 'bot@example.com',
            'JIRA_API_TOKEN': 'jira-secret'}))
        answer = tracker._legacy_send('GET', '/myself', 'SEC', 'SEC_082_TEST')
        self.assertEqual((answer.status, answer.body, answer.failure), (200, {'ok': True}, None))
        self.assertTrue(plain.requests[0]['authorization'].startswith('Basic '))


# -- 4. GITLAB_URL / JIRA_URL on the Settings page --------------------------------------------------------------------
# They were saved from the SCM Integration tab behind `netcheck.check_admin_address`. The tab is gone
# (INTG-SCM-TAB-RETIRE-01 part D) and so is their field: the Settings form cannot write an address any more, whatever
# a crafted request carries, so no address reaches the database without the check a saved connection passes (that
# check is pinned on the connection form's own tests). The rule is kept as: nothing is written, nothing is trusted.

class SettingsAddressCheckTest(unittest.TestCase):

    UPDATE = '/config/settings/update'
    LEGACY_KEYS = ('GITLAB_URL', 'JIRA_URL', 'JIRA_EMAIL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_API_TOKEN',
                   'AZURE_DEVOPS_TOKEN')

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        admin = User(id='sec082-admin', name='Admin', email='sec082-admin@example.com')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def stored(self, key):
        from models.dashboard import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return row.value if row else None

    def test_the_settings_form_no_longer_owns_an_address_or_a_legacy_credential(self):
        from routes.config import SETTINGS_KEY_CATEGORY, _settings_form_owns
        for key in self.LEGACY_KEYS:
            with self.subTest(key=key):
                self.assertNotIn(key, SETTINGS_KEY_CATEGORY)
                self.assertFalse(_settings_form_owns(key))

    def test_a_crafted_post_of_an_address_writes_nothing_for_any_category_and_asks_no_check(self):
        from services.integrations import netcheck
        with patch.object(netcheck, 'check_admin_address') as check:
            for category in ('application', 'scans', 'ai-review', 'scm-integration'):
                for key in ('GITLAB_URL', 'JIRA_URL'):
                    for value in ('https://gitlab.example.com', 'http://127.0.0.1:8080', 'https://169.254.169.254'):
                        with self.subTest(category=category, key=key, value=value):
                            self.client.post(self.UPDATE, data={'active_category': category, key: value})
                            self.assertIsNone(self.stored(key))
        check.assert_not_called()

    def test_a_crafted_post_of_a_legacy_credential_writes_nothing(self):
        self.client.post(self.UPDATE, data={'active_category': 'application', 'GITLAB_API_TOKEN': 'glpat-x',
                                            'JIRA_EMAIL': 'a@example.com', 'AZURE_DEVOPS_TOKEN': 'pat-x'})
        for key in ('GITLAB_API_TOKEN', 'JIRA_EMAIL', 'AZURE_DEVOPS_TOKEN'):
            self.assertIsNone(self.stored(key), key)

    def test_the_address_check_a_connection_form_uses_still_refuses_a_metadata_address(self):
        from services.integrations import netcheck
        self.assertFalse(netcheck.check_admin_address('https://169.254.169.254').ok)


# -- 5. the keyword argument -----------------------------------------------------------------------------------------

class UploaderKeywordTest(unittest.TestCase):

    def test_every_resolve_native_user_id_call_in_the_config_routes_names_its_display_name(self):
        with open(os.path.join(ROOT, 'routes', 'config.py'), encoding='utf-8') as handle:
            tree = ast.parse(handle.read())
        calls = [node for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and getattr(node.func, 'attr', None) == 'resolve_native_user_id']
        self.assertTrue(calls)
        positional_name = [node.lineno for node in calls if len(node.args) > 1]
        self.assertEqual(positional_name, [], 'the second positional parameter is `username`, not the display name')


if __name__ == '__main__':
    unittest.main()
