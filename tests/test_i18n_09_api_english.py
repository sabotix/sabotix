"""I18N-09: with a Turkish default, the manual-scan API answers in English, byte for byte.

The same refusals are translated on the scan pages (`exc.user_message()`, the `i18n_text` filter). Through the
API they must stay the English `str(exc)` and the stored English `error`, and the job status must not grow the
page-only `error_i18n` key. The catalog has no Turkish for these msgids yet (I18N-08), so gettext is replaced by
one that marks its output whenever the active locale is Turkish: a translation leaking into the API would show.
"""
import json
import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ManualScanJob
from services import scan_runner_service as runner
from services.api_token_service import generate_api_token
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase

NO_CLONE_TOKEN = ('No clone credential found. Checked: project override, product override, global SCM token '
                  '(by host), MANUAL_SCAN_CLONE_TOKEN. Configure a token in project/product settings or in System '
                  'Settings for the matching SCM provider.')


def _marking_gettext(s, **kw):
    from flask_babel import get_locale
    text = s % kw if kw else s
    return '«' + text + '»' if str(get_locale()) == 'tr' else text


class ApiStaysEnglishTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        # TOK-01: a scan token acts only on the projects it names.
        _, self.raw = generate_api_token(name='i18n-09-api', scopes='read,scan', created_by_email='t@example.com',
                                         project_ids=[self.environment.product_id])
        db.session.commit()
        self.patches = [patch('utils.errors.gettext', _marking_gettext),
                        patch('utils.stored_text.gettext', _marking_gettext)]
        for p in self.patches:
            p.start()
        self._default_locale('tr')

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self._default_locale('en')
        super().tearDown()

    def _default_locale(self, locale):
        from services.branding_service import BrandingService
        self.app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', locale)
        BrandingService.invalidate_cache()

    def _fresh_request_state(self):
        """The test's app context is shared by every request (see ManualScanTestBase.login): clear the locale
        Flask-Babel cached on `g` so each request selects its own."""
        from flask_babel import refresh
        refresh()

    def _post(self, **body):
        self._fresh_request_state()
        payload = {'environment_id': self.environment.id, 'ref': 'main', **body}
        return self.client.post('/api/v2/manual-scans/', data=json.dumps(payload), content_type='application/json',
                                headers={'Authorization': f'Token {self.raw}'})

    def _status(self, job_id):
        self._fresh_request_state()
        return self.client.get(f'/api/v2/manual-scans/{job_id}/', headers={'Authorization': f'Token {self.raw}'})

    def test_the_marker_would_show_a_translation(self):
        """The check below is only meaningful if a Turkish request does reach the marker."""
        from services import manual_scan_service as ms
        from utils.errors import N_
        with self.app.test_request_context('/findings'):
            self._fresh_request_state()
            shown = ms.ScopeError(N_('Ref is longer than %(max_ref_length)s characters.'),
                                  max_ref_length=255).user_message()
        self.assertEqual(shown, '«Ref is longer than 255 characters.»')

    def test_a_refusal_is_the_english_sentence(self):
        response = self._post(scope='/etc')
        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.get_json(),
                         {'detail': "Scope path must be repository-relative, not absolute: '/etc'"})

        response = self._post(ref='-x')
        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.get_json(), {'detail': "Ref may not start with \"-\" or \"/\": '-x'"})

    def test_a_stored_error_is_english_and_the_status_is_the_same_in_both_languages(self):
        job = self.enqueue()
        self.enable_manual_scans(MANUAL_SCAN_CLONE_TOKEN='',
                                 GITLAB_API_TOKEN='', GITLAB_URL='')
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s_client(FakeK8sTransport()))
        self.assertEqual(result['reason'], NO_CLONE_TOKEN)
        db.session.expire_all()
        job = db.session.get(ManualScanJob, job.id)
        self.assertIsNotNone(job.error_i18n)                          # the page has something to translate

        turkish = self._status(job.id)
        self.assertEqual(turkish.status_code, 200)
        body = turkish.get_json()
        self.assertEqual(body['error'], NO_CLONE_TOKEN)
        self.assertEqual({t['error'] for t in body['tasks']}, {NO_CLONE_TOKEN})
        self.assertNotIn('error_i18n', turkish.get_data(as_text=True))
        self.assertNotIn('«', turkish.get_data(as_text=True))

        self._default_locale('en')
        english = self._status(job.id)
        self.assertEqual(english.get_data(), turkish.get_data())
