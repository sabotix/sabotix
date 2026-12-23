"""GEMINI4-01: the Gemini generationConfig per model family, shared by the review call and Test Connection, and the
reply text read from the non-thought parts."""
import unittest
from unittest.mock import MagicMock, patch

from flask import Flask

from services.ai_review_service import (
    GOOGLE_GEMINI4_THINKING_LEVEL,
    _google_generation_config,
    _request_google_ai_studio,
    google_reply_text,
)


def _google_response(parts):
    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = {
        'candidates': [{'content': {'parts': parts}, 'finishReason': 'STOP'}],
        'usageMetadata': {'totalTokenCount': 10, 'promptTokenCount': 5, 'candidatesTokenCount': 5},
    }
    return resp


class GoogleReviewPayloadTest(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        self.ctx.pop()

    def _sent_config(self, model, base=None):
        with patch('requests.post', return_value=_google_response([{'text': '{"verdict": "ok"}'}])) as post:
            reply = _request_google_ai_studio('prompt', 'key', model, max_tokens=base, quiet=True)
        self.assertIsNotNone(reply)
        return post.call_args.kwargs['json']['generationConfig']

    def test_flash_lite_switches_thinking_off(self):
        cfg = self._sent_config('gemini-3.1-flash-lite')
        self.assertEqual(cfg['thinkingConfig'], {'thinkingBudget': 0})
        self.assertEqual(cfg['maxOutputTokens'], 3000)

    def test_gemini_3_8_flash_unchanged(self):
        cfg = self._sent_config('gemini-3.8-flash')
        self.assertEqual(cfg['thinkingConfig'], {'thinkingBudget': 0})
        self.assertEqual(cfg['maxOutputTokens'], 3000)

    def test_gemini_3_pro_gets_headroom_and_no_thinking_config(self):
        cfg = self._sent_config('gemini-3.1-pro-preview')
        self.assertNotIn('thinkingConfig', cfg)
        self.assertEqual(cfg['maxOutputTokens'], 8000)

    def test_gemini_4_sends_level_never_budget(self):
        for model in ('gemini-4-hydrogen', 'gemini-4-neon', 'gemini-4-carbon'):
            cfg = self._sent_config(model)
            self.assertEqual(cfg['thinkingConfig'], {'thinkingLevel': GOOGLE_GEMINI4_THINKING_LEVEL}, model)
            self.assertNotIn('thinkingBudget', cfg['thinkingConfig'], model)
            self.assertEqual(cfg['maxOutputTokens'], 8000, model)

    def test_gemini_4_keeps_a_larger_base(self):
        self.assertEqual(self._sent_config('gemini-4-hydrogen', base=12000)['maxOutputTokens'], 12000)

    def test_other_names_unchanged(self):
        expected = {'temperature': 0.1, 'maxOutputTokens': 3000}
        self.assertEqual(_google_generation_config('gemma-3-27b-it', 3000), expected)
        self.assertEqual(_google_generation_config(None, 3000), expected)

    def test_model_name_case_is_ignored(self):
        cfg = _google_generation_config('Gemini-4-Hydrogen', 50)
        self.assertIn('thinkingLevel', cfg['thinkingConfig'])

    def test_thought_part_first_returns_the_verdict(self):
        parts = [{'text': 'reasoning about the finding', 'thought': True}, {'text': '{"verdict": "ok"}'}]
        with patch('requests.post', return_value=_google_response(parts)):
            reply = _request_google_ai_studio('prompt', 'key', 'gemini-4-hydrogen', quiet=True)
        self.assertIsNotNone(reply)
        self.assertEqual(reply.content, '{"verdict": "ok"}')

    def test_only_thought_parts_is_empty(self):
        self.assertEqual(google_reply_text([{'text': 'thinking', 'thought': True}]), '')
        self.assertEqual(google_reply_text([]), '')
        self.assertEqual(google_reply_text(None), '')

    def test_text_parts_are_joined(self):
        self.assertEqual(google_reply_text([{'text': 'a'}, {'text': 'b', 'thought': False}]), 'ab')


class TestConnectionGoogleConfigTest(unittest.TestCase):
    def setUp(self):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        from models import User, db
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        admin = User(id='gem4-admin', name='Admin', email='admin@gem4.test')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def _probe(self, model, parts):
        with patch('requests.post', return_value=_google_response(parts)) as post:
            response = self.client.post('/config/test/ai-review', json={
                'provider': 'google', 'GOOGLE_AI_STUDIO_API_KEY': 'k', 'GOOGLE_AI_STUDIO_MODEL': model})
        self.assertEqual(response.status_code, 200)
        return response.get_json(), post.call_args.kwargs['json']['generationConfig']

    def test_gemini_4_probe_gets_headroom_and_level(self):
        body, cfg = self._probe('gemini-4-hydrogen', [{'text': 'x', 'thought': True}, {'text': '{"status": "ok"}'}])
        self.assertTrue(body['success'], body)
        self.assertEqual(cfg['maxOutputTokens'], 8000)
        self.assertEqual(cfg['thinkingConfig'], {'thinkingLevel': GOOGLE_GEMINI4_THINKING_LEVEL})

    def test_flash_lite_probe_keeps_50_tokens_and_budget_zero(self):
        body, cfg = self._probe('gemini-3.1-flash-lite', [{'text': '{"status": "ok"}'}])
        self.assertTrue(body['success'], body)
        self.assertEqual(cfg['maxOutputTokens'], 50)
        self.assertEqual(cfg['thinkingConfig'], {'thinkingBudget': 0})


if __name__ == '__main__':
    unittest.main()
