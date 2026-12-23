"""
ONBOARD-01 part C: installation-level AI review display state (`services/ai_review_state.py`).

Verifies acceptance point 1:
- All five states from §2.3 (`off`, `no_provider`, `ready`, `paused`, `unknown`)
  and `AiState.shows_as_off`.
- Exceptions while reading settings or provider/licence state resolve to `unknown`.
- No outbound HTTP calls and no writes in any state.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from services.ai_review_state import (
    NO_PROVIDER,
    OFF,
    PAUSED,
    READY,
    UNKNOWN,
    AiState,
    state,
)
from tests import pg_support


_AI_SETTING_KEYS = (
    'AI_REVIEW_ENABLED',
    'OPENROUTER_ENABLED',
    'OPENAI_API_KEY',
    'OPENROUTER_API_KEY',
    'GOOGLE_AI_STUDIO_API_KEY',
    'CUSTOM_OPENAI_ENABLED',
    'CUSTOM_OPENAI_API_KEY',
    'CUSTOM_OPENAI_ENDPOINT',
    'CUSTOM_OPENAI_MODEL',
    'AI_GATEWAY_ENABLED',
    'AI_GATEWAY_ACKNOWLEDGED_AT',
    'INTEL_FEED_URL',
    'INTEL_FEED_LICENCE_KEY',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__OPENROUTER',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__GOOGLE_AI_STUDIO',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__CUSTOM_OPENAI',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__AI_GATEWAY',
)


class _DictSettings:
    """Minimal read-only settings double for unit-testing `state(settings=...)`."""

    def __init__(self, values=None):
        self._values = dict(values or {})

    def get(self, key, default=None):
        return self._values.get(key, default)


class _RaisingSettings:
    """Settings double that raises on every read."""

    def get(self, key, default=None):
        raise RuntimeError(f"cannot read {key}")


class AiReviewStateTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self._clear_ai_settings()

    def tearDown(self):
        self._clear_ai_settings()
        self.db.session.remove()
        self.ctx.pop()

    def _clear_ai_settings(self):
        from models.dashboard import SystemSetting
        for key in _AI_SETTING_KEYS:
            row = self.db.session.get(SystemSetting, key)
            if row is not None:
                self.db.session.delete(row)
        self.db.session.commit()

    def test_off_when_switch_disabled(self):
        # Default (unset) is off.
        res = state()
        self.assertEqual(res, AiState(OFF))
        self.assertTrue(res.shows_as_off)

        # Explicit '0' is off even if an API key is configured.
        self.settings.set('AI_REVIEW_ENABLED', '0')
        self.settings.set('OPENROUTER_API_KEY', 'sk-test-key')
        res = state()
        self.assertEqual(res.kind, OFF)
        self.assertTrue(res.shows_as_off)

    def test_no_provider_when_on_and_nothing_usable_or_cooling_down(self):
        self.settings.set('AI_REVIEW_ENABLED', '1')
        res = state()
        self.assertEqual(res, AiState(NO_PROVIDER))
        self.assertTrue(res.shows_as_off)

    def test_ready_when_own_provider_usable(self):
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENROUTER_API_KEY', 'sk-test-key')
        res = state()
        self.assertEqual(res, AiState(READY))
        self.assertFalse(res.shows_as_off)

    def test_ready_when_google_provider_usable(self):
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('GOOGLE_AI_STUDIO_API_KEY', 'gm-test-key')
        res = state()
        self.assertEqual(res, AiState(READY))
        self.assertFalse(res.shows_as_off)

    def test_ready_when_gateway_usable(self):
        self.settings.set('AI_REVIEW_ENABLED', '1')
        with patch('services.ai_review_service._gateway_usable', return_value=True):
            res = state()
        self.assertEqual(res, AiState(READY))
        self.assertFalse(res.shows_as_off)

    def test_ready_when_provider_in_quota_cooldown(self):
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENROUTER_API_KEY', 'sk-test-key')
        future = (datetime.now(timezone.utc) + timedelta(minutes=25)).isoformat()
        self.settings.set('AI_REVIEW_QUOTA_COOLDOWN_UNTIL__OPENROUTER', future)

        # Provider is not usable right now, but is in cooldown -> ready (not no_provider).
        from services import ai_review_service
        self.assertFalse(ai_review_service.own_provider_usable(self.settings))
        self.assertFalse(ai_review_service._gateway_usable(self.settings))

        res = state()
        self.assertEqual(res, AiState(READY))
        self.assertFalse(res.shows_as_off)

    def test_expired_cooldown_without_usable_provider_is_no_provider(self):
        self.settings.set('AI_REVIEW_ENABLED', '1')
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        self.settings.set('AI_REVIEW_QUOTA_COOLDOWN_UNTIL__OPENROUTER', past)
        res = state()
        self.assertEqual(res, AiState(NO_PROVIDER))
        self.assertTrue(res.shows_as_off)

    def test_paused_when_licence_forbids_ai_review(self):
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENROUTER_API_KEY', 'sk-test-key')
        with patch('services.ai_review_service._licence_allows_ai_review', return_value=False):
            res = state()
        self.assertEqual(res, AiState(PAUSED))
        self.assertFalse(res.shows_as_off)

        # Still paused when no provider is configured, because licence gates before providers.
        self.settings.set('OPENROUTER_API_KEY', '')
        with patch('services.ai_review_service._licence_allows_ai_review', return_value=False):
            res = state()
        self.assertEqual(res, AiState(PAUSED))
        self.assertFalse(res.shows_as_off)

    def test_unknown_on_read_exception_or_missing_settings(self):
        res = state(settings=_RaisingSettings())
        self.assertEqual(res, AiState(UNKNOWN))
        self.assertFalse(res.shows_as_off)

        self.settings.set('AI_REVIEW_ENABLED', '1')
        with patch('services.ai_review_service._licence_allows_ai_review', side_effect=RuntimeError('boom')):
            res = state()
        self.assertEqual(res, AiState(UNKNOWN))
        self.assertFalse(res.shows_as_off)

        with patch.dict(self.app.config, {'SETTINGS_SERVICE': None}):
            res = state()
        self.assertEqual(res, AiState(UNKNOWN))
        self.assertFalse(res.shows_as_off)

    def test_a_settings_object_passed_in_is_the_one_read(self):
        self.assertEqual(state(settings=_DictSettings({'AI_REVIEW_ENABLED': '0'})), AiState(OFF))
        self.assertEqual(state(settings=_DictSettings({'AI_REVIEW_ENABLED': '1'})), AiState(NO_PROVIDER))
        self.assertEqual(
            state(settings=_DictSettings({'AI_REVIEW_ENABLED': '1', 'OPENROUTER_API_KEY': 'k'})),
            AiState(READY),
        )

    def test_no_outbound_calls_and_no_writes_in_any_state(self):
        from models.dashboard import AIReview, AuditLog, SystemSetting

        def _counts():
            return (
                self.db.session.query(SystemSetting).count(),
                self.db.session.query(AuditLog).count(),
                self.db.session.query(AIReview).count(),
            )

        # The quota pause is read from the installation's own settings (see the two tests above), not from an object
        # passed in, so it has no row here.
        scenarios = [
            ('off', _DictSettings({'AI_REVIEW_ENABLED': '0'}), True, OFF),
            ('no_provider', _DictSettings({'AI_REVIEW_ENABLED': '1'}), True, NO_PROVIDER),
            ('ready_key', _DictSettings({'AI_REVIEW_ENABLED': '1', 'OPENROUTER_API_KEY': 'k'}), True, READY),
            ('paused', _DictSettings({'AI_REVIEW_ENABLED': '1'}), False, PAUSED),
            ('unknown', _RaisingSettings(), True, UNKNOWN),
        ]

        before = _counts()
        with patch('requests.Session.request', side_effect=AssertionError('outbound call')), \
                patch('requests.request', side_effect=AssertionError('outbound call')), \
                patch('requests.get', side_effect=AssertionError('outbound call')), \
                patch('requests.post', side_effect=AssertionError('outbound call')), \
                patch.object(self.settings, 'set', side_effect=AssertionError('settings write')), \
                patch.object(self.settings, 'delete', side_effect=AssertionError('settings write')), \
                patch.object(self.settings, 'stage', side_effect=AssertionError('settings write')), \
                patch.object(self.settings, 'stage_delete', side_effect=AssertionError('settings write')):
            for label, cfg, licence_ok, expected_kind in scenarios:
                with patch('services.ai_review_service._licence_allows_ai_review', return_value=licence_ok):
                    res = state(settings=cfg)
                self.assertEqual(res.kind, expected_kind, label)

        self.assertEqual(_counts(), before)


if __name__ == '__main__':
    unittest.main()
