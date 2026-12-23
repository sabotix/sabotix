"""INT-06 part G: the AI gateway's settings, the administrator's switch and its routes, the installation id, the
Connected features row and the data notice (`services/ai_gateway_service.py`, `routes/ai_gateway.py`).

- Off by default; turning it on needs the data notice's current version and the feed address and key, writes the
  acceptance with the switch and an audit row in one transaction; turning it off keeps the acceptance.
- A raised notice version needs a new acceptance (until then the gateway is not configured).
- The switch is not the generic settings form's to write; the priority is (40 by default, K9).
- The installation id is made once, is a lower-case UUID and two workers read back one value.
- Admin only; the test endpoint reads usage from a local fake gateway and counts as no review.
"""
import os
import unittest
import uuid
from unittest.mock import patch

from tests import pg_support
from tests.ai_gateway_fake import KEY, FakeGateway, error

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

FEED_URL = 'https://feed.example.com/feed/v1/'
GATEWAY_KEYS = ('AI_GATEWAY_ENABLED', 'AI_GATEWAY_ACKNOWLEDGED_AT', 'AI_GATEWAY_NOTICE_VERSION', 'AI_GATEWAY_PRIORITY',
                'AI_GATEWAY_INSTALLATION_ID', 'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY')


class _Case(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls._env = patch.dict(os.environ, {})
        cls._env.start()
        for key in GATEWAY_KEYS:
            os.environ.pop(key, None)
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()
        cls._env.stop()

    def setUp(self):
        from models import User, db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self._clean()
        for user_id, role in (('g06-admin', 'admin'), ('g06-secadmin', 'sec_admin')):
            if not db.session.get(User, user_id):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.example')
                user.role = role
                db.session.add(user)
        db.session.commit()

    def tearDown(self):
        self.db.session.rollback()
        self._clean()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import AuditLog, SystemSetting
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(GATEWAY_KEYS)).delete(
            synchronize_session=False)
        self.db.session.query(AuditLog).filter(AuditLog.action.like('ai_gateway_%')).delete(synchronize_session=False)
        self.db.session.commit()
        from services import ai_gateway_service
        ai_gateway_service.reset_state()
        self.forget()

    def forget(self):
        """The settings service memoises reads on `g` for the request; a test that writes between reads drops it."""
        from flask import g
        g.pop('_settings_request_memo', None)

    def configure_feed(self, url=FEED_URL, key=KEY):
        self.settings.set('INTEL_FEED_URL', url)
        self.settings.set('INTEL_FEED_LICENCE_KEY', key, is_secret=True)
        self.forget()

    def client_as(self, user_id):
        from flask import g
        g.pop('_login_user', None)
        self.forget()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True
        return client

    def user(self, user_id='g06-admin'):
        from models import User
        return self.db.session.get(User, user_id)

    def audit(self, action):
        from models import AuditLog
        return AuditLog.query.filter(AuditLog.action == action).all()


class SwitchTests(_Case):

    def test_it_is_off_and_unaccepted_by_default(self):
        from services import ai_gateway_service as service
        self.assertFalse(service.switched_on(self.settings))
        self.assertFalse(service.acknowledged(self.settings))
        self.assertFalse(service.configured(self.settings))
        self.assertEqual(service.priority(self.settings), 40)

    def test_enable_records_the_acceptance_with_the_switch_and_an_audit_row(self):
        from services import ai_gateway_service as service
        self.configure_feed()
        service.enable(self.user(), self.settings, notice_version=service.NOTICE_VERSION)
        self.forget()
        self.assertTrue(service.switched_on(self.settings))
        self.assertTrue(service.acknowledged(self.settings))
        self.assertTrue(service.configured(self.settings))
        (row,) = self.audit('ai_gateway_enabled')
        self.assertEqual((row.target_type, row.target_id, row.user_id), ('setting', 'AI_GATEWAY_ENABLED', 'g06-admin'))
        self.assertNotIn(KEY, row.detail or '')

    def test_enable_refuses_a_notice_version_it_did_not_show(self):
        from services import ai_gateway_service as service
        from utils.errors import AdminInputError
        self.configure_feed()
        for wrong in (None, 0, service.NOTICE_VERSION + 1):
            with self.assertRaises(AdminInputError):
                service.enable(self.user(), self.settings, notice_version=wrong)
        self.forget()
        self.assertFalse(service.switched_on(self.settings))
        self.assertEqual(self.audit('ai_gateway_enabled'), [])

    def test_enable_needs_the_ai_review_right_of_the_licence(self):
        """INT-06 G/H review L3: a direct POST without the right records no acceptance."""
        from services import ai_gateway_service as service
        from services import licence_service
        from utils.errors import AdminInputError
        self.configure_feed()
        with patch.object(licence_service, 'allows', return_value=False):
            with self.assertRaises(AdminInputError):
                service.enable(self.user(), self.settings, notice_version=service.NOTICE_VERSION)
        self.db.session.rollback()
        self.forget()
        self.assertFalse(service.switched_on(self.settings))
        self.assertEqual(self.audit('ai_gateway_enabled'), [])

    def test_enable_needs_the_feed_address_and_key(self):
        from services import ai_gateway_service as service
        from utils.errors import AdminInputError
        with self.assertRaises(AdminInputError):
            service.enable(self.user(), self.settings, notice_version=service.NOTICE_VERSION)
        self.settings.set('INTEL_FEED_URL', FEED_URL)
        self.forget()
        with self.assertRaises(AdminInputError):
            service.enable(self.user(), self.settings, notice_version=service.NOTICE_VERSION)
        self.db.session.rollback()
        self.forget()
        self.assertFalse(service.switched_on(self.settings))

    def test_a_raised_notice_version_needs_a_new_acceptance(self):
        from services import ai_gateway_service as service
        self.configure_feed()
        service.enable(self.user(), self.settings, notice_version=service.NOTICE_VERSION)
        self.forget()
        self.assertTrue(service.configured(self.settings))
        with patch.object(service, 'NOTICE_VERSION', service.NOTICE_VERSION + 1):
            self.assertFalse(service.acknowledged(self.settings))
            self.assertFalse(service.configured(self.settings))
            self.assertTrue(service.switched_on(self.settings))

    def test_disable_keeps_the_acceptance_and_audits(self):
        from services import ai_gateway_service as service
        self.configure_feed()
        service.enable(self.user(), self.settings, notice_version=service.NOTICE_VERSION)
        service.disable(self.user(), self.settings)
        self.forget()
        self.assertFalse(service.switched_on(self.settings))
        self.assertTrue(service.acknowledged(self.settings))
        self.assertEqual(len(self.audit('ai_gateway_disabled')), 1)

    def test_an_unusable_feed_address_or_key_means_not_configured(self):
        from services import ai_gateway_service as service
        for url, key in (('http://feed.example.com/feed/v1/', KEY), (FEED_URL, 'has a space'), ('', KEY), (FEED_URL, '')):
            self.settings.set('INTEL_FEED_URL', url)
            self.settings.set('INTEL_FEED_LICENCE_KEY', key, is_secret=True)
            self.forget()
            self.assertIsNone(service.configuration(self.settings), (url, key))
        self.configure_feed()
        self.assertEqual(service.configuration(self.settings), (FEED_URL, KEY))
        self.assertEqual(service.host_of(self.settings), 'feed.example.com')

    def test_the_priority_reads_like_the_other_providers(self):
        from services import ai_gateway_service as service
        for raw, expected in (('', 40), ('25', 25), (' 7 ', 7), ('x', 999)):
            self.settings.set('AI_GATEWAY_PRIORITY', raw)
            self.forget()
            self.assertEqual(service.priority(self.settings), expected, raw)

    def test_the_settings_form_owns_neither_the_priority_nor_the_switch(self):
        from routes.config import SETTINGS_KEY_CATEGORY, _settings_form_owns
        # INT-06 G/H review L2: the priority moved to the administrator's card (OWN_EDITOR).
        self.assertNotIn('AI_GATEWAY_PRIORITY', SETTINGS_KEY_CATEGORY)
        for key in ('AI_GATEWAY_PRIORITY', 'AI_GATEWAY_ENABLED', 'AI_GATEWAY_ACKNOWLEDGED_AT', 'AI_GATEWAY_NOTICE_VERSION',
                    'AI_GATEWAY_INSTALLATION_ID'):
            self.assertFalse(_settings_form_owns(key), key)


class InstallationIdTests(_Case):

    def test_it_is_made_once_and_is_a_lower_case_uuid(self):
        from services import ai_gateway_service as service
        first = service.installation_id()
        self.assertEqual(str(uuid.UUID(first)), first)
        self.assertEqual(service.installation_id(), first)

    def test_a_row_written_by_another_worker_wins(self):
        from models import SystemSetting
        from services import ai_gateway_service as service
        winner = str(uuid.uuid4())
        self.db.session.add(SystemSetting(key='AI_GATEWAY_INSTALLATION_ID', value=winner, is_secret=False))
        self.db.session.commit()
        self.assertEqual(service.installation_id(), winner)

    def test_a_stored_value_that_is_not_a_canonical_uuid_is_replaced_once(self):
        from models import SystemSetting
        from services import ai_gateway_service as service
        self.db.session.add(SystemSetting(key='AI_GATEWAY_INSTALLATION_ID', value='NOT-A-UUID', is_secret=False))
        self.db.session.commit()
        made = service.installation_id()
        self.assertEqual(str(uuid.UUID(made)), made)
        self.assertEqual(service.installation_id(), made)


class RouteTests(_Case):

    def post(self, client, path, **data):
        return client.post(f'/config/ai-gateway/{path}', data=data)

    def test_enable_needs_the_checkbox_and_the_notice_version(self):
        from services import ai_gateway_service as service
        self.configure_feed()
        client = self.client_as('g06-admin')
        self.post(client, 'enable', notice_version=str(service.NOTICE_VERSION))
        self.post(client, 'enable', acknowledge='1', notice_version='999')
        self.post(client, 'enable', acknowledge='1')
        self.forget()
        self.assertFalse(service.switched_on(self.settings))
        response = self.post(client, 'enable', acknowledge='1', notice_version=str(service.NOTICE_VERSION))
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/config/settings/ai-review'))
        self.forget()
        self.assertTrue(service.configured(self.settings))
        self.assertEqual(len(self.audit('ai_gateway_enabled')), 1)
        self.post(client, 'disable')
        self.forget()
        self.assertFalse(service.switched_on(self.settings))

    def test_only_an_admin_may_use_it(self):
        from services import ai_gateway_service as service
        self.configure_feed()
        client = self.client_as('g06-secadmin')
        for path in ('enable', 'disable'):
            response = self.post(client, path, acknowledge='1', notice_version=str(service.NOTICE_VERSION))
            self.assertEqual(response.status_code, 302, path)
            self.assertNotIn('ai-review', response.headers['Location'])
        # The JSON endpoint answers 403 JSON, not a redirect its script cannot read (G/H review I2).
        response = self.post(client, 'test')
        self.assertEqual(response.status_code, 403)
        self.assertFalse(response.get_json()['success'])
        self.forget()
        self.assertFalse(service.switched_on(self.settings))
        self.assertEqual(self.audit('ai_gateway_enabled'), [])

    def test_an_anonymous_visitor_is_sent_to_sign_in(self):
        response = self.app.test_client().post('/config/ai-gateway/enable', data={'acknowledge': '1'})
        self.assertEqual(response.status_code, 302)
        self.assertNotIn('ai-review', response.headers['Location'])

    def turn_on(self, url):
        from services import ai_gateway_service as service
        self.configure_feed(url=url)
        service.enable(self.user(), self.settings, notice_version=service.NOTICE_VERSION)
        self.forget()

    def test_the_connection_test_reads_the_usage_and_counts_as_no_review(self):
        client = self.client_as('g06-admin')
        with FakeGateway() as fake:
            self.turn_on(fake.url)
            body = self.post(client, 'test').get_json()
            self.assertTrue(body['success'])
            self.assertEqual(body['usage']['used'], 5)
            self.assertEqual(body['usage']['limit'], 100)
            self.assertEqual([(s.method, s.path) for s in fake.seen], [('GET', '/ai/v1/usage')])
            self.assertNotIn(KEY, str(body))
            fake.script(error(401, 'key_rejected'))
            refused = self.post(client, 'test').get_json()
            self.assertFalse(refused['success'])
            self.assertEqual(refused['message'], 'The gateway did not accept the licence key.')
            self.assertNotIn('text that must never be kept', str(refused))

    def test_the_connection_test_without_a_feed_address_says_so(self):
        body = self.post(self.client_as('g06-admin'), 'test').get_json()
        self.assertFalse(body['success'])
        self.assertIn('intel feed address', body['message'])

    def test_the_connection_test_does_not_pause_the_gateway(self):
        from services import ai_review_service
        client = self.client_as('g06-admin')
        with FakeGateway() as fake:
            self.turn_on(fake.url)
            fake.script(error(402, 'licence_inactive'))
            self.assertFalse(self.post(client, 'test').get_json()['success'])
        self.assertIsNone(ai_review_service.get_quota_cooldown_until('AI_GATEWAY'))


class OutboundRowAndNoticeTests(_Case):

    def row(self):
        from services import outbound_registry
        self.forget()
        (row,) = outbound_registry.evaluate(self.settings, keys={'ai_gateway'})
        return row

    def test_the_row_follows_the_feed_configuration_and_the_acceptance(self):
        from services import ai_gateway_service as service
        from services.outbound_registry import NOT_CONFIGURED, OFF, ON
        self.assertEqual(self.row()['state'], NOT_CONFIGURED)
        self.configure_feed()
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.assertEqual(self.row()['state'], OFF)
        service.enable(self.user(), self.settings, notice_version=service.NOTICE_VERSION)
        row = self.row()
        self.assertEqual(row['state'], ON)
        self.assertEqual(row['destination'], 'feed.example.com')
        self.assertNotIn(KEY, str(row))
        self.assertEqual(row['group'], 'ai')

    def test_the_row_names_the_one_session_site(self):
        from services.outbound_registry import PATHS
        (path,) = [p for p in PATHS if p.key == 'ai_gateway']
        self.assertEqual(path.callers, ('services/ai_gateway_client.py:AiGatewayClient._new_session',))
        self.assertIn('AI_GATEWAY_ENABLED', path.switches)

    def test_the_data_notice_is_versioned_and_says_who_receives_it(self):
        from services import ai_gateway_service as service
        notice = service.data_notice()
        self.assertEqual(notice['version'], service.NOTICE_VERSION)
        text = ' '.join(str(p) for p in notice['paragraphs'])
        for needle in ('code excerpt', 'sub-processors', 'no copy', 'stores no prompt'):
            self.assertIn(needle, text)
        self.assertTrue(str(notice['acknowledgement']))
        self.assertTrue(str(notice['title']))

    def test_every_refusal_has_our_sentence_and_never_the_gateways(self):
        from services import ai_gateway_protocol as protocol
        from services import ai_gateway_service as service
        from services.ai_gateway_client import GatewayRefusal
        for code in list(protocol.ERROR_STATUS) + ['unreachable', 'bad_answer', 'redirect']:
            sentence = service.refusal_sentence(GatewayRefusal(code))
            self.assertTrue(sentence.endswith('.'), code)
            self.assertNotIn('text that must never be kept', sentence)


if __name__ == '__main__':
    unittest.main()
