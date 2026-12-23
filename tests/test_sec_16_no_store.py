"""SEC-16 hardening: every response that carries a once-shown secret is `Cache-Control: no-store`.

A back/forward cache, a history entry or a proxy must not keep a value the person can see only once. The shared
helper is `utils.cache_headers.no_store`; this file asserts the header on each response that holds such a value:

- the new API token: the create redirect, and the GET it lands on (the token travels as a one-shot flash that is
  consumed while that page renders, so the GET cannot know beforehand and is always `no-store`);
- the webhook secret generated or rotated on a connection (the POST answered with the card);
- the KC-01 temporary password, on create and on reset;
- the pipeline token the CI wizard makes (step 4 answer);
- a setting revealed through the settings page's eye button (JSON).
"""
import os
import re
import unittest

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import test_cigen_03_wizard as wizard
from tests import test_kc_01_user_provisioning as kc01
from tests.intg09_webhook_support import WebhookCase


def assert_no_store(case, response):
    case.assertEqual(response.headers.get('Cache-Control'), 'no-store')
    case.assertEqual(response.headers.get('Pragma'), 'no-cache')


class HelperTest(unittest.TestCase):

    def test_the_helper_sets_both_headers_and_returns_the_response(self):
        from flask import Response
        from utils.cache_headers import no_store
        response = Response('x')
        self.assertIs(no_store(response), response)
        assert_no_store(self, response)


class ApiTokenAndRevealTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        self.db = db
        admin = User(id='ns-admin', name='Admin', email='ns-admin@example.com')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'ns-admin'
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_a_new_api_token_is_never_cacheable_on_the_response_that_shows_it(self):
        created = self.client.post('/config/api-tokens/create',
                                   data={'name': 'ci-token', 'scopes': ['read'], 'all_projects': '1'})
        self.assertEqual(created.status_code, 200)        # TOK-01: shown in this response, not after a redirect
        self.assertRegex(created.get_data(as_text=True), r'sec_live_[A-Za-z0-9_-]+')
        assert_no_store(self, created)

    def test_the_token_page_is_no_store_with_no_flash_too(self):
        page = self.client.get('/config/api-tokens')
        self.assertEqual(page.status_code, 200)
        assert_no_store(self, page)

    def test_a_revealed_setting_is_no_store(self):
        self.app.config['SETTINGS_SERVICE'].set('OPENAI_API_KEY', 'sk-test-123', is_secret=True)
        response = self.client.post('/config/settings/reveal', json={'key': 'OPENAI_API_KEY'})
        self.assertEqual(response.get_json()['value'], 'sk-test-123')
        assert_no_store(self, response)


class WebhookSecretTest(WebhookCase):

    def test_generating_and_rotating_the_secret_answer_no_store(self):
        connection = self.gitlab_connection()
        client = self.admin_client()
        for _round in ('generate', 'rotate'):
            with self.subTest(_round):
                response = client.post(f'/config/integrations/{connection.id}/webhook/secret')
                self.assertEqual(response.status_code, 200)
                self.assertIsNotNone(re.search(r'data-webhook-secret-once>whsec_', response.get_data(as_text=True)))
                assert_no_store(self, response)


class TemporaryPasswordTest(kc01.ProvisioningTestBase):

    def test_create_and_reset_answer_no_store(self):
        created = self.create()
        self.assertIsNotNone(self.shown_password(created))
        assert_no_store(self, created)
        target = self.local_user(email='new.person@example.com')['id']
        reset = self.client.post(f'/config/users/{target}/reset-password')
        self.assertIsNotNone(self.shown_password(reset))
        assert_no_store(self, reset)


class PipelineTokenTest(wizard.WizardCase):

    def test_the_wizard_token_answer_is_no_store(self):
        response = self.client('admin').post('/integration/token',
                                             data=dict(self.ready(), token_name='no-store-wizard-token'))
        self.assertEqual(response.status_code, 200)
        self.assertRegex(response.get_data(as_text=True), r'sec_live_[A-Za-z0-9_-]+')
        assert_no_store(self, response)


if __name__ == '__main__':
    unittest.main()
