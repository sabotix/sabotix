"""INT-06 route errors: the unexpected-exception branch of the four AI gateway endpoints (`routes/ai_gateway.py`).

Enable, disable and priority roll the session back and flash a fixed sentence with a correlation ID; the connection test
answers JSON with a reference (SEC-07, SEC-10). For each, a service call that writes a pending row and then raises an
exception whose text looks like a secret must leave: no exception text in the answer, a reference in the answer that is
also in the log, no switch, priority or audit row changed (the rollback), and the status code the route gives today
(302 back to the AI Review tab for the three form posts, 200 JSON with `success: false` for the test).
"""
import re
import unittest
from unittest.mock import patch

from tests.test_int_06_gateway_settings import _Case

SECRET_TEXT = 'sk-live-LEAK-marker psycopg2 password=hunter2'


class _Boom(RuntimeError):
    pass


class GatewayRouteErrorTests(_Case):

    def setUp(self):
        super().setUp()
        from services import ai_gateway_service as service
        self.service = service
        self.configure_feed()
        self.client = self.client_as('g06-admin')

    def stored(self, key):
        """The value in the database, read fresh (`None` when there is no row)."""
        from models import SystemSetting
        self.db.session.rollback()
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return None if row is None else row.value

    def flashed(self, client):
        with client.session_transaction() as sess:
            return list(sess.get('_flashes', []))

    def pending_write_then_raise(self, key, value):
        """A service call that got as far as staging a write on the session, then failed."""
        def fail(*args, **kwargs):
            from models import db
            self.service._upsert(db.session, key, value)
            db.session.flush()
            raise _Boom(SECRET_TEXT)
        return fail

    def assert_form_answer(self, response, logs):
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/config/settings/ai-review'))
        flashes = self.flashed(self.client)
        self.assertEqual(len(flashes), 1, flashes)
        category, message = flashes[0]
        self.assertEqual(category, 'danger')
        self.assertNotIn(SECRET_TEXT, message)
        self.assertNotIn('hunter2', message)
        self.assertNotIn('sk-live', message)
        self.assertNotIn('_Boom', message)
        match = re.search(r'correlation ID: ([0-9a-f]{12})\)', message)
        self.assertIsNotNone(match, message)
        self.assertTrue(any(f'correlation_id={match.group(1)}' in line for line in logs.output), logs.output)
        return message

    def assert_nothing_written(self, *audit_actions):
        for action in audit_actions:
            self.assertEqual(self.audit(action), [], action)
        self.assertEqual(self.stored('AI_GATEWAY_ENABLED'), None)
        self.assertEqual(self.stored('AI_GATEWAY_ACKNOWLEDGED_AT'), None)
        self.assertEqual(self.stored('AI_GATEWAY_NOTICE_VERSION'), None)

    def test_enable_failure_flashes_a_reference_and_keeps_no_row(self):
        failing = self.pending_write_then_raise('AI_GATEWAY_ENABLED', '1')
        with patch('services.ai_gateway_service.enable', side_effect=failing), \
                self.assertLogs('utils.errors', level='ERROR') as logs:
            response = self.client.post('/config/ai-gateway/enable', data={
                'acknowledge': '1', 'notice_version': str(self.service.NOTICE_VERSION)})
        message = self.assert_form_answer(response, logs)
        self.assertIn('The included AI service could not be turned on.', message)
        self.assertIn('[AI_GATEWAY_ENABLE]', logs.output[0])
        self.assert_nothing_written('ai_gateway_enabled', 'ai_gateway_disabled')
        self.forget()
        self.assertFalse(self.service.switched_on(self.settings))

    def test_disable_failure_flashes_a_reference_and_leaves_the_switch_on(self):
        from services import ai_gateway_service as service
        self.settings.set('AI_GATEWAY_ENABLED', '1')
        self.forget()
        failing = self.pending_write_then_raise('AI_GATEWAY_ENABLED', '0')
        with patch('services.ai_gateway_service.disable', side_effect=failing), \
                self.assertLogs('utils.errors', level='ERROR') as logs:
            response = self.client.post('/config/ai-gateway/disable')
        message = self.assert_form_answer(response, logs)
        self.assertIn('The included AI service could not be turned off.', message)
        self.assertIn('[AI_GATEWAY_DISABLE]', logs.output[0])
        self.assertEqual(self.audit('ai_gateway_disabled'), [])
        self.assertEqual(self.stored('AI_GATEWAY_ENABLED'), '1')
        self.forget()
        self.assertTrue(service.switched_on(self.settings))

    def test_priority_failure_flashes_a_reference_and_keeps_the_old_priority(self):
        self.settings.set('AI_GATEWAY_PRIORITY', '35')
        self.forget()
        failing = self.pending_write_then_raise('AI_GATEWAY_PRIORITY', '7')
        with patch('services.ai_gateway_service.set_priority', side_effect=failing), \
                self.assertLogs('utils.errors', level='ERROR') as logs:
            response = self.client.post('/config/ai-gateway/priority', data={'priority': '7'})
        message = self.assert_form_answer(response, logs)
        self.assertIn('The priority could not be saved.', message)
        self.assertIn('[AI_GATEWAY_PRIORITY]', logs.output[0])
        self.assertEqual(self.audit('ai_gateway_priority_changed'), [])
        self.assertEqual(self.stored('AI_GATEWAY_PRIORITY'), '35')
        self.forget()
        self.assertEqual(self.service.priority(self.settings), 35)

    def test_connection_test_failure_answers_json_with_a_reference_and_no_text(self):
        with patch('services.ai_gateway_service.check_connection', side_effect=_Boom(SECRET_TEXT)), \
                self.assertLogs('utils.errors', level='ERROR') as logs:
            response = self.client.post('/config/ai-gateway/test')
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertFalse(body['success'])
        self.assertNotIn('usage', body)
        raw = response.get_data(as_text=True)
        for leaked in (SECRET_TEXT, 'hunter2', 'sk-live', '_Boom'):
            self.assertNotIn(leaked, raw)
        self.assertIn('The connection could not be tested', body['message'])
        match = re.search(r'\(reference ([0-9a-f]{12})\)', body['message'])
        self.assertIsNotNone(match, body['message'])
        self.assertTrue(any(f'correlation_id={match.group(1)}' in line for line in logs.output), logs.output)
        self.assertIn('[AI_GATEWAY_TEST]', logs.output[0])
        self.assert_nothing_written('ai_gateway_enabled', 'ai_gateway_disabled', 'ai_gateway_priority_changed')
        self.assertEqual(self.stored('AI_GATEWAY_PRIORITY'), None)


if __name__ == '__main__':
    unittest.main()
