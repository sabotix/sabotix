"""INT-06 G/H security review M1: at the outbound check the licence's own AI review limit (PROD-05) is asked before
the gateway wait, in the batch and in the interactive path, so when both hold the licence-limit row is written (the
longer-lived reason) and not the gateway's pause row (static: reads the source).

The review's open findings, fixed here (`ReviewFollowUps`, against the database and a
local fake gateway): L1 a good connection test with room ends a gateway pause; L2 only an administrator sets the
gateway's priority, on the card (`POST /config/ai-gateway/priority`, audited); I1 the connection test sends nothing
unless the service is on and its current notice accepted; I2 the JSON test endpoint answers a non-admin with 403 JSON."""
import ast
import re
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / 'services' / 'ai_review_service.py'


def _calls_in_order(function_name):
    tree = ast.parse(SOURCE.read_text(encoding='utf-8'))
    fn = next(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == function_name)
    calls = [node for node in ast.walk(fn) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)]
    return [(node.lineno, node.func.id) for node in sorted(calls, key=lambda node: (node.lineno, node.col_offset))]


class LicenceLimitBeforeGatewayWait(unittest.TestCase):
    def _check(self, function_name):
        names = [name for _, name in _calls_in_order(function_name)
                 if name in ('should_trigger_ai_review', '_stopped_by_licence_cap', '_waits_for_gateway',
                             '_abandon_out_of_scope', '_call_llm')]
        start = names.index('should_trigger_ai_review')
        exit_ = names[start:names.index('_call_llm')]
        self.assertEqual(exit_[:4], ['should_trigger_ai_review', '_stopped_by_licence_cap', '_waits_for_gateway',
                                     '_abandon_out_of_scope'], function_name)

    def test_the_batch_exit(self):
        self._check('_review_one_batch_finding')

    def test_the_interactive_exit(self):
        self._check('_perform_review')


from tests.ai_gateway_fake import KEY, Answer, FakeGateway  # noqa: E402
from tests.test_int_06_gateway_settings import _Case  # noqa: E402

COOLDOWN = 'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__AI_GATEWAY'


class ReviewFollowUps(_Case):
    """INT-06 G/H review L1, L2, I1, I2."""

    def setUp(self):
        super().setUp()
        self.fake = FakeGateway()
        self.fake.__enter__()
        self.addCleanup(self.fake.__exit__, None, None, None)

    def tearDown(self):
        # Inside the app context that the base tearDown pops (an addCleanup would run after it).
        from models import SystemSetting
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter(SystemSetting.key == COOLDOWN).delete(synchronize_session=False)
        self.db.session.commit()
        super().tearDown()

    def turn_on(self):
        from services import ai_gateway_service as service
        self.configure_feed(url=self.fake.url, key=KEY)
        service.enable(self.user(), self.settings, notice_version=service.NOTICE_VERSION)
        self.forget()

    # I1
    def test_the_connection_test_sends_nothing_while_the_service_is_off(self):
        self.configure_feed(url=self.fake.url, key=KEY)
        response = self.client_as('g06-admin').post('/config/ai-gateway/test')
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.get_json()['success'])
        self.assertEqual(self.fake.seen, [])

    def test_the_connection_test_sends_nothing_until_a_changed_notice_is_accepted(self):
        from unittest.mock import patch

        from services import ai_gateway_service as service
        self.turn_on()
        with patch.object(service, 'NOTICE_VERSION', service.NOTICE_VERSION + 1):
            response = self.client_as('g06-admin').post('/config/ai-gateway/test')
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.get_json()['success'])
        self.assertEqual(self.fake.seen, [])

    # I2
    def test_the_connection_test_answers_a_non_admin_with_a_json_403(self):
        self.turn_on()
        response = self.client_as('g06-secadmin').post('/config/ai-gateway/test')
        self.assertEqual(response.status_code, 403)
        self.assertFalse(response.get_json()['success'])
        self.assertEqual(self.fake.seen, [])

    # L1
    def test_a_good_test_with_room_ends_a_pause(self):
        from services import ai_review_service as ars
        self.turn_on()
        self.settings.set(COOLDOWN, '2099-01-01T00:00:00+00:00')
        self.forget()
        response = self.client_as('g06-admin').post('/config/ai-gateway/test')
        self.assertTrue(response.get_json()['success'])
        self.forget()
        self.assertIsNone(ars.get_quota_cooldown_until(ars.GATEWAY_COOLDOWN_PROVIDER))

    def test_a_good_test_at_the_limit_keeps_the_pause(self):
        from services import ai_review_service as ars
        self.turn_on()
        self.fake.script(Answer(200, {'used': 100, 'limit': 100, 'period': 'month',
                                      'resets_at': '2099-01-01T00:00:00Z', 'state': 'active', 'tokens_month': 1}))
        self.settings.set(COOLDOWN, '2099-01-01T00:00:00+00:00')
        self.forget()
        self.client_as('g06-admin').post('/config/ai-gateway/test')
        self.forget()
        self.assertIsNotNone(ars.get_quota_cooldown_until(ars.GATEWAY_COOLDOWN_PROVIDER))

    # L2
    def test_the_settings_form_no_longer_owns_the_priority(self):
        from routes.config import SETTINGS_KEY_CATEGORY, _settings_form_owns
        self.assertFalse(_settings_form_owns('AI_GATEWAY_PRIORITY'))
        self.assertNotIn('AI_GATEWAY_PRIORITY', SETTINGS_KEY_CATEGORY)

    def test_an_admin_sets_the_priority_on_the_card_and_it_is_audited(self):
        from services import ai_gateway_service as service
        response = self.client_as('g06-admin').post('/config/ai-gateway/priority', data={'priority': '5'})
        self.assertEqual(response.status_code, 302)
        self.forget()
        self.assertEqual(service.priority(self.settings), 5)
        self.assertEqual(len(self.audit('ai_gateway_priority_changed')), 1)

    def test_the_card_carries_the_priority_form_for_an_admin_only(self):
        self.configure_feed(url=self.fake.url, key=KEY)
        self.settings.set('AI_GATEWAY_PRIORITY', '35')
        self.forget()
        page = self.client_as('g06-admin').get('/config/settings/ai-review').get_data(as_text=True)
        form = re.search(r'<form[^>]*id="gw-priority-form".*?</form>', page, re.S)
        self.assertIsNotNone(form)
        self.assertIn('name="csrf_token"', form.group(0))
        self.assertRegex(form.group(0), r'name="priority"[^>]*value="35"')
        page = self.client_as('g06-secadmin').get('/config/settings/ai-review').get_data(as_text=True)
        self.assertNotIn('gw-priority-form', page)
        self.assertNotIn('name="AI_GATEWAY_PRIORITY"', page)

    def test_a_security_administrator_cannot_set_the_priority(self):
        from services import ai_gateway_service as service
        self.client_as('g06-secadmin').post('/config/ai-gateway/priority', data={'priority': '1'})
        self.forget()
        self.assertEqual(service.priority(self.settings), service.DEFAULT_PRIORITY)
        self.assertEqual(self.audit('ai_gateway_priority_changed'), [])

    def test_a_priority_that_is_not_a_whole_number_from_1_to_999_is_refused(self):
        from services import ai_gateway_service as service
        for raw in ('', '0', '1000', 'x', '2.5', '-3'):
            with self.subTest(raw=raw):
                self.client_as('g06-admin').post('/config/ai-gateway/priority', data={'priority': raw})
                self.forget()
                self.assertEqual(service.priority(self.settings), service.DEFAULT_PRIORITY)
        self.assertEqual(self.audit('ai_gateway_priority_changed'), [])


if __name__ == '__main__':
    unittest.main()
