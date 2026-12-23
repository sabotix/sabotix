import os
import unittest
from unittest.mock import patch, MagicMock
from flask import Flask

from services.ai_review_service import (
    DEFAULT_GOOGLE_TRIAGE_MODEL,
    DEFAULT_GOOGLE_DECISION_MODEL,
    DEFAULT_GOOGLE_MODEL,
    resolve_google_model,
    _dispatch_llm,
    LLMReviewResult,
)
from services.migration_service import _migrate_102_seed_google_ai_studio_tiered_models
from models import db, SystemSetting


class TestAIReviewTieredGoogleModels(unittest.TestCase):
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
        self.assertEqual(DEFAULT_GOOGLE_TRIAGE_MODEL, 'gemini-3.1-flash-lite')
        self.assertEqual(DEFAULT_GOOGLE_DECISION_MODEL, 'gemini-3.8-flash')
        self.assertEqual(DEFAULT_GOOGLE_MODEL, 'gemini-3.8-flash')

    def test_resolve_google_model_defaults(self):
        with self.app.app_context():
            mock_settings = MagicMock()
            mock_settings.get.return_value = None
            self.app.config['SETTINGS_SERVICE'] = mock_settings

            # Triage / automated verify flows
            self.assertEqual(resolve_google_model(flow='AUTO_TRIAGE'), 'gemini-3.1-flash-lite')
            self.assertEqual(resolve_google_model(flow='triage'), 'gemini-3.1-flash-lite')
            self.assertEqual(resolve_google_model(flow='batch'), 'gemini-3.1-flash-lite')
            self.assertEqual(resolve_google_model(flow='verify'), 'gemini-3.1-flash-lite')

            # Decision / human review flows
            self.assertEqual(resolve_google_model(flow='false_positive'), 'gemini-3.8-flash')
            self.assertEqual(resolve_google_model(flow='risk_accepted'), 'gemini-3.8-flash')
            self.assertEqual(resolve_google_model(flow='interactive'), 'gemini-3.8-flash')
            self.assertEqual(resolve_google_model(flow=None), 'gemini-3.8-flash')

    def test_resolve_google_model_explicit_override(self):
        with self.app.app_context():
            self.assertEqual(
                resolve_google_model(flow='AUTO_TRIAGE', explicit_model='custom-gemini-x'),
                'custom-gemini-x',
            )
            self.assertEqual(
                resolve_google_model(flow='false_positive', explicit_model='custom-gemini-y'),
                'custom-gemini-y',
            )

    def test_resolve_google_model_custom_settings(self):
        with self.app.app_context():
            mock_settings = MagicMock()

            def fake_get(key, default=None):
                if key == 'GOOGLE_AI_STUDIO_MODEL_TRIAGE':
                    return 'gemini-3.6-flash'
                if key == 'GOOGLE_AI_STUDIO_MODEL_DECISION':
                    return 'gemini-2.5-pro'
                return None

            mock_settings.get.side_effect = fake_get
            self.app.config['SETTINGS_SERVICE'] = mock_settings

            self.assertEqual(resolve_google_model(flow='AUTO_TRIAGE'), 'gemini-3.6-flash')
            self.assertEqual(resolve_google_model(flow='false_positive'), 'gemini-2.5-pro')

    def test_resolve_google_model_legacy_fallback(self):
        with self.app.app_context():
            mock_settings = MagicMock()

            def fake_get(key, default=None):
                if key == 'GOOGLE_AI_STUDIO_MODEL':
                    return 'gemini-custom-override'
                return None

            mock_settings.get.side_effect = fake_get
            self.app.config['SETTINGS_SERVICE'] = mock_settings

            # When specific triage/decision settings are absent but user configured legacy GOOGLE_AI_STUDIO_MODEL
            self.assertEqual(resolve_google_model(flow='AUTO_TRIAGE'), 'gemini-custom-override')
            self.assertEqual(resolve_google_model(flow='false_positive'), 'gemini-custom-override')

    def test_dispatch_llm_routes_to_tiered_google_models(self):
        with self.app.app_context():
            mock_settings = MagicMock()
            mock_settings.get.side_effect = lambda k, d=None: {
                'OPENROUTER_ENABLED': '0',
                'GOOGLE_AI_STUDIO_API_KEY': 'AIzaFakeGoogleKey',
                'GOOGLE_AI_STUDIO_PRIORITY': '1',
            }.get(k, d)
            self.app.config['SETTINGS_SERVICE'] = mock_settings

            with patch('services.ai_review_service._call_google_ai_studio') as mock_call_google:
                fake_result = LLMReviewResult('confirmed', 'Looks real', 'google-ai-studio:gemini-3.1-flash-lite')
                mock_call_google.return_value = fake_result

                # Triage dispatch
                _dispatch_llm('test prompt', flow='AUTO_TRIAGE')
                mock_call_google.assert_called_once()
                called_model = mock_call_google.call_args.kwargs.get('model') or mock_call_google.call_args[0][2]
                self.assertEqual(called_model, 'gemini-3.1-flash-lite')

                mock_call_google.reset_mock()

                # Decision dispatch
                fake_result_dec = LLMReviewResult('false_positive', 'Not a bug', 'google-ai-studio:gemini-3.8-flash')
                mock_call_google.return_value = fake_result_dec
                _dispatch_llm('test prompt', flow='false_positive')
                mock_call_google.assert_called_once()
                called_model = mock_call_google.call_args.kwargs.get('model') or mock_call_google.call_args[0][2]
                self.assertEqual(called_model, 'gemini-3.8-flash')

    def test_migration_102_seeds_google_tiered_settings(self):
        with self.app.app_context():
            _migrate_102_seed_google_ai_studio_tiered_models(self.app)

            triage_setting = db.session.get(SystemSetting, 'GOOGLE_AI_STUDIO_MODEL_TRIAGE')
            self.assertIsNotNone(triage_setting)
            self.assertEqual(triage_setting.value, 'gemini-3.1-flash-lite')

            decision_setting = db.session.get(SystemSetting, 'GOOGLE_AI_STUDIO_MODEL_DECISION')
            self.assertIsNotNone(decision_setting)
            self.assertEqual(decision_setting.value, 'gemini-3.8-flash')


if __name__ == '__main__':
    unittest.main()
