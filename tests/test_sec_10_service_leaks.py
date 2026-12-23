"""SEC-10 (6, 8, 11): service messages that a route flashes carry a reference, never an exception's text.

(6) GitLab issue creation returned ``str(e)`` and the remote body (``"GitLab Error {status}: {resp.text}"``); the
tracker adapter hands that on as ``{'error': ...}`` and ``routes/projects.py`` flashes it. (8) The Keycloak role sync
returned ``str(e)``, flashed as "Keycloak sync failed: …". (11) Branding wrapped Pillow's text into the
``BrandingValidationError`` that ``routes/branding.py`` flashes. No database is needed: the text is checked where the
route takes it from.
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs


class GitLabIssueCreateTest(unittest.TestCase):

    def _tracker(self):
        from services.gitlab_service import GitLabService
        from services.issue_tracker.gitlab import GitLabTrackerService
        tracker = GitLabTrackerService.__new__(GitLabTrackerService)
        tracker._gl = GitLabService(default_url='https://gitlab.example')
        tracker._token = 'app-token'
        return tracker

    def test_a_request_that_raises_is_flashed_with_a_reference(self):
        # The secret sits in the path: since SEC-082b I11 a query is taken off a logged address
        # (tests/test_sec_082b_transport.py), and the log must still keep the exception under the reference.
        import requests
        with patch('requests.sessions.Session.request',
                   side_effect=requests.exceptions.ConnectionError(f'https://gitlab.internal/{FAKE_SECRET}/api')), \
             captured_logs() as logs:
            ok, result = self._tracker().create_issue('group/app', 'title', 'body')
        self.assertFalse(ok)
        assert_hidden(self, result['error'], logs, contains='GitLab')

    def test_an_unexpected_status_shows_the_status_and_logs_the_body(self):
        response = MagicMock(status_code=422, text=f'{{"message": "label {FAKE_SECRET} is invalid"}}')
        with patch('requests.sessions.Session.request', return_value=response), captured_logs() as logs:
            ok, result = self._tracker().create_issue('group/app', 'title', 'body')
        self.assertFalse(ok)
        assert_hidden(self, result['error'], logs, contains='HTTP 422')

    def test_the_known_statuses_keep_their_own_messages(self):
        response = MagicMock(status_code=403, text=FAKE_SECRET)
        with patch('requests.sessions.Session.request', return_value=response):
            ok, result = self._tracker().create_issue('group/app', 'title', 'body')
        self.assertEqual(result['error'],
                         'Permission denied. You do not have access to create issues in this project.')


class KeycloakRoleSyncTest(unittest.TestCase):

    def test_a_failed_sync_returns_a_reference_not_the_exception(self):
        from services.keycloak_service import KeycloakService
        service = KeycloakService(MagicMock())
        with patch.object(service, '_resolve_keycloak_id',
                          side_effect=RuntimeError(f'https://keycloak.internal/admin?secret={FAKE_SECRET}')), \
             captured_logs() as logs:
            ok, message = service.set_user_role('user-1', 'admin', user_email='u@example.com')
        self.assertFalse(ok)
        assert_hidden(self, message, logs)


class BrandingImageTest(unittest.TestCase):

    def test_an_unreadable_upload_is_refused_with_a_reference(self):
        from services.branding_service import BrandingService, BrandingValidationError
        with patch('services.branding_service.Image.open', side_effect=OSError(f'decoder {FAKE_SECRET} failed')), \
             captured_logs() as logs, self.assertRaises(BrandingValidationError) as raised:
            BrandingService._validate_image(b'not really an image')
        assert_hidden(self, str(raised.exception), logs, contains='Invalid or corrupted image file')

    def test_a_favicon_that_cannot_be_built_is_refused_with_a_reference(self):
        from services.branding_service import BrandingService, BrandingValidationError
        with patch.object(BrandingService, 'get_logo_data', return_value=(b'logo', 'image/png')), \
             patch('services.branding_service.Image.open', side_effect=OSError(f'decoder {FAKE_SECRET} failed')), \
             captured_logs() as logs, self.assertRaises(BrandingValidationError) as raised:
            BrandingService.generate_favicon_from_logo()
        assert_hidden(self, str(raised.exception), logs, contains='Could not build a favicon from the logo')


if __name__ == '__main__':
    unittest.main()
