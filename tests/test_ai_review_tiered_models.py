import os
import unittest
from unittest.mock import patch, MagicMock
from flask import Flask

from services.ai_review_service import (
    DEFAULT_TRIAGE_MODEL,
    DEFAULT_DECISION_MODEL,
    DEFAULT_MODEL,
    resolve_openrouter_model,
    describe_model_used,
    _dispatch_llm,
    LLMReviewResult,
)
from services.migration_service import _migrate_097_seed_ai_review_tiered_models
from models import db, SystemSetting


class TestAIReviewTieredModels(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config['TESTING'] = True
        self.app.config['SQLALCHEMY_DATABASE_URI'] = os.environ['DATABASE_URL']
        self.app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
        db.init_app(self.app)

        with self.app.app_context():
            db.create_all()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    def test_constants(self):
        self.assertEqual(DEFAULT_TRIAGE_MODEL, 'z-ai/glm-5.3-flash:floor')
        self.assertEqual(DEFAULT_DECISION_MODEL, 'google/gemini-3.8-flash:floor')
        self.assertEqual(DEFAULT_MODEL, 'google/gemini-3.8-flash:floor')
        self.assertTrue(DEFAULT_TRIAGE_MODEL.endswith(':floor'))
        self.assertTrue(DEFAULT_DECISION_MODEL.endswith(':floor'))

    def test_resolve_openrouter_model_defaults(self):
        with self.app.app_context():
            # Mock settings service with no custom values
            mock_settings = MagicMock()
            mock_settings.get.return_value = None
            self.app.config['SETTINGS_SERVICE'] = mock_settings

            # Triage / automated verify flows
            self.assertEqual(resolve_openrouter_model(flow='AUTO_TRIAGE'), 'z-ai/glm-5.3-flash:floor')
            self.assertEqual(resolve_openrouter_model(flow='triage'), 'z-ai/glm-5.3-flash:floor')
            self.assertEqual(resolve_openrouter_model(flow='batch'), 'z-ai/glm-5.3-flash:floor')
            self.assertEqual(resolve_openrouter_model(flow='verify'), 'z-ai/glm-5.3-flash:floor')

            # Decision / human review flows
            self.assertEqual(resolve_openrouter_model(flow='false_positive'), 'google/gemini-3.8-flash:floor')
            self.assertEqual(resolve_openrouter_model(flow='risk_accepted'), 'google/gemini-3.8-flash:floor')
            self.assertEqual(resolve_openrouter_model(flow='interactive'), 'google/gemini-3.8-flash:floor')
            self.assertEqual(resolve_openrouter_model(flow=None), 'google/gemini-3.8-flash:floor')

    def test_resolve_openrouter_model_explicit_override(self):
        with self.app.app_context():
            self.assertEqual(
                resolve_openrouter_model(flow='AUTO_TRIAGE', explicit_model='custom/model-x'),
                'custom/model-x',
            )
            self.assertEqual(
                resolve_openrouter_model(flow='false_positive', explicit_model='custom/model-y'),
                'custom/model-y',
            )

    def test_resolve_openrouter_model_custom_settings(self):
        with self.app.app_context():
            mock_settings = MagicMock()

            def fake_get(key, default=None):
                if key == 'AI_REVIEW_MODEL_TRIAGE':
                    return 'google/gemini-3.8-flash:floor'
                if key == 'AI_REVIEW_MODEL_DECISION':
                    return 'anthropic/claude-3.5-sonnet:floor'
                return None

            mock_settings.get.side_effect = fake_get
            self.app.config['SETTINGS_SERVICE'] = mock_settings

            self.assertEqual(resolve_openrouter_model(flow='AUTO_TRIAGE'), 'google/gemini-3.8-flash:floor')
            self.assertEqual(resolve_openrouter_model(flow='false_positive'), 'anthropic/claude-3.5-sonnet:floor')

    def test_resolve_openrouter_model_legacy_fallback(self):
        with self.app.app_context():
            mock_settings = MagicMock()

            def fake_get(key, default=None):
                if key == 'AI_REVIEW_MODEL':
                    return 'mistralai/mistral-large-2407'
                return None

            mock_settings.get.side_effect = fake_get
            self.app.config['SETTINGS_SERVICE'] = mock_settings

            # When specific triage/decision settings are absent but user configured legacy AI_REVIEW_MODEL
            self.assertEqual(resolve_openrouter_model(flow='AUTO_TRIAGE'), 'mistralai/mistral-large-2407')
            self.assertEqual(resolve_openrouter_model(flow='false_positive'), 'mistralai/mistral-large-2407')

    def test_dispatch_llm_routes_to_tiered_models(self):
        with self.app.app_context():
            mock_settings = MagicMock()
            mock_settings.get.side_effect = lambda k, d=None: {
                'OPENROUTER_ENABLED': '1',
                'OPENAI_API_KEY': 'sk-or-fake-test-key',
                'OPENROUTER_PRIORITY': '10',
            }.get(k, d)
            self.app.config['SETTINGS_SERVICE'] = mock_settings

            with patch('services.ai_review_service._call_openrouter') as mock_call_or:
                fake_result = LLMReviewResult('confirmed', 'Looks real', 'z-ai/glm-5.3-flash:floor')
                fake_result.routing_detail = 'StreamLake'
                mock_call_or.return_value = fake_result

                # Triage dispatch
                _dispatch_llm('test prompt', flow='AUTO_TRIAGE')
                mock_call_or.assert_called_once()
                called_model = mock_call_or.call_args.kwargs.get('model') or mock_call_or.call_args[0][2]
                self.assertEqual(called_model, 'z-ai/glm-5.3-flash:floor')

                mock_call_or.reset_mock()

                # Decision dispatch
                _dispatch_llm('test prompt', flow='false_positive')
                mock_call_or.assert_called_once()
                called_model = mock_call_or.call_args.kwargs.get('model') or mock_call_or.call_args[0][2]
                self.assertEqual(called_model, 'google/gemini-3.8-flash:floor')

    def test_describe_model_used_with_floor_suffix(self):
        desc1 = describe_model_used("openrouter:z-ai/glm-5.3-flash:floor via StreamLake")
        self.assertEqual(desc1, {
            'model': 'glm-5.3-flash:floor',
            'provider': 'OpenRouter',
            'upstream': 'StreamLake',
        })

        desc2 = describe_model_used("openrouter:google/gemini-3.8-flash:floor via Google AI Studio")
        self.assertEqual(desc2, {
            'model': 'gemini-3.8-flash:floor',
            'provider': 'OpenRouter',
            'upstream': 'Google AI Studio',
        })

    def test_migration_097_seeds_tiered_settings(self):
        with self.app.app_context():
            _migrate_097_seed_ai_review_tiered_models(self.app)

            triage_setting = db.session.get(SystemSetting, 'AI_REVIEW_MODEL_TRIAGE')
            self.assertIsNotNone(triage_setting)
            self.assertEqual(triage_setting.value, 'z-ai/glm-5.3-flash:floor')

            decision_setting = db.session.get(SystemSetting, 'AI_REVIEW_MODEL_DECISION')
            self.assertIsNotNone(decision_setting)
            self.assertEqual(decision_setting.value, 'google/gemini-3.8-flash:floor')

    def test_openrouter_max_tokens_and_migration_098(self):
        from services.ai_review_service import OPENROUTER_MAX_OUTPUT_TOKENS, _normalize_openrouter_max_tokens
        from services.ai_review_jobs import DEFAULT_MAX_CONCURRENT_JOBS
        from services.migration_service import _migrate_098_seed_openrouter_max_tokens

        self.assertEqual(OPENROUTER_MAX_OUTPUT_TOKENS, 6000)
        self.assertEqual(DEFAULT_MAX_CONCURRENT_JOBS, 6)
        self.assertEqual(_normalize_openrouter_max_tokens('invalid'), 6000)
        self.assertEqual(_normalize_openrouter_max_tokens(100), 6000)  # below min 256
        self.assertEqual(_normalize_openrouter_max_tokens(8000), 8000)

        with self.app.app_context():
            # Seed initial '4' to test upgrade
            existing = db.session.get(SystemSetting, 'AI_REVIEW_MAX_CONCURRENT_JOBS')
            if existing:
                existing.value = '4'
                db.session.commit()

            _migrate_098_seed_openrouter_max_tokens(self.app)
            max_setting = db.session.get(SystemSetting, 'OPENROUTER_MAX_TOKENS')
            self.assertIsNotNone(max_setting)
            self.assertEqual(max_setting.value, '6000')

            concurrency_setting = db.session.get(SystemSetting, 'AI_REVIEW_MAX_CONCURRENT_JOBS')
            self.assertIsNotNone(concurrency_setting)
            self.assertEqual(concurrency_setting.value, '6')


if __name__ == '__main__':
    unittest.main()
