"""I18N-08 F4 and F5, landed with I18N-09: two scan-page texts the WebKit acceptance found in English.

F4: the setup box's "Scanning is disabled…" line (scan_runner_service.configuration_issues) is gettext, and the
`ManualScanError` lines in it use `user_message()`.
F5: the runner log panel's status message follows the reader's language.

`get_job_logs` feeds both the scan page's log panel (`/scans/<id>/logs.json`) and the API
(`/api/v2/manual-scans/<id>/logs/`). Its `message` stays the English sentence; `message_i18n` carries the msgid for
the page, which shows it through `i18n_text`. The API answers byte for byte as before: English `message`, no
`message_i18n` key. As in test_i18n_09_api_english, gettext is replaced by one that marks Turkish output, so the
test does not depend on the catalog.
"""
import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from services.api_token_service import generate_api_token
from tests.manual_scan_test_utils import ManualScanTestBase

NOT_STARTED = 'Runner has not started; no container logs exist yet.'


def _marking_gettext(s, **kw):
    from flask_babel import get_locale
    text = s % kw if kw else s
    return '«' + text + '»' if str(get_locale()) == 'tr' else text


class LogMessageTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.job = self.enqueue()          # queued: no runner Job yet, the first branch of get_job_logs
        # TOK-01: a scan_logs token acts only on the projects it names.
        _, self.raw = generate_api_token(name='i18n-09-logs', scopes='read,scan,scan_logs',
                                         created_by_email='t@example.com', project_ids=[self.job.project_id])
        db.session.commit()
        self.patch = patch('utils.stored_text.gettext', _marking_gettext)
        self.patch.start()
        self._default_locale('tr')

    def tearDown(self):
        self.patch.stop()
        self._default_locale('en')
        super().tearDown()

    def _default_locale(self, locale):
        from services.branding_service import BrandingService
        self.app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', locale)
        BrandingService.invalidate_cache()

    def test_the_setup_box_speaks_the_readers_language(self):
        from services import scan_runner_service as runner
        self.disable_manual_scans()
        with patch('services.scan_runner_service.gettext', _marking_gettext), \
                patch('utils.errors.gettext', _marking_gettext), \
                self.app.test_request_context('/scans'):
            import flask_babel
            flask_babel.refresh()
            issues = runner.configuration_issues()
        self.assertIn('«Scanning is disabled. An administrator must enable Scans in Settings.»', issues)
        self.assertTrue(all(issue.startswith('«') for issue in issues), issues)

    def test_the_service_keeps_english_and_names_the_msgid(self):
        from services import manual_scan_service as ms
        from services.scan_log_service import get_job_logs
        result = get_job_logs(db.session, self.job, settings=ms.get_settings(self.app))
        self.assertEqual(result['message'], NOT_STARTED)
        self.assertEqual(result['message_i18n'], {'msgid': NOT_STARTED, 'params': {}})

    def test_the_log_panel_shows_the_readers_language(self):
        self.login(self.maintainer.id)
        body = self.client.get(f'/scans/{self.job.id}/logs.json').get_json()
        self.assertEqual(body['message'], '«' + NOT_STARTED + '»')
        self.assertNotIn('message_i18n', body)

    def test_the_api_answers_in_english_as_before(self):
        body = self.client.get(f'/api/v2/manual-scans/{self.job.id}/logs/',
                               headers={'Authorization': f'Token {self.raw}'}).get_json()
        self.assertEqual(body['message'], NOT_STARTED)
        self.assertNotIn('message_i18n', body)


if __name__ == '__main__':
    import unittest
    unittest.main()
