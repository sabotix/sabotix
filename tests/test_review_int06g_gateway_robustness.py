"""Security review of INT-06 part G (cloud/review-int06-g): what the gateway client and the provider do with answers
they did not expect, and with pauses that overlap.

FINDING 2 (low). `AiGatewayClient` promises "every answer is a `GatewayReply` or a `GatewayRefusal`, never raised".
`parse_moment` catches `ValueError` only, but `datetime.astimezone` raises `OverflowError` for a time at the edge of the
calendar with an offset (`0001-01-01T00:00:00+14:00`, `9999-12-31T23:59:59-14:00`). Such a value arrives in the optional
`X-Secops-AI-Resets-At` header of a good answer and in the `resets_at` of an error. `_request_gateway` has no
`try`, so the exception leaves `_dispatch_llm`: a paid, valid answer is lost and the providers after the gateway are not
tried. Reachable by a TLS-intercepting proxy (the client trusts the pod's corporate CA bundle) or a gateway bug.

FINDING 3 (low). `_pause_gateway` overwrites the gateway's cooldown with whatever the latest refusal asks for. A request
that was already in flight when a long pause began (a licence limit pauses until the period resets, up to 35 days)
and comes back `licence_inactive` or as the third failure in a row writes a one-hour or ten-minute pause over it, so the
gateway is asked again early.

FINDING 4 (low). The client accepts a model name of up to 200 characters from the gateway (`_MODEL`) and the review is
saved as `ai-gateway:<model>`, but `ai_review.model_used` is `VARCHAR(100)`. A longer name makes the commit fail,
the review is marked failed, and the catch-up sweep sends the same prompt again for three days.

These tests pass once the client never raises, a shorter pause never replaces a longer one, and the recorded model fits
its column. No real address and no real key: the gateway is `tests/ai_gateway_fake.py` on 127.0.0.1.
"""
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from tests import pg_support
from tests.ai_gateway_fake import INSTALLATION_ID, KEY, FakeGateway, completion, error

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

EDGE_MOMENTS = ('0001-01-01T00:00:00+14:00', '9999-12-31T23:59:59-14:00')

OWN_KEYS = ('AI_GATEWAY_ENABLED', 'AI_GATEWAY_ACKNOWLEDGED_AT', 'AI_GATEWAY_NOTICE_VERSION', 'AI_GATEWAY_PRIORITY',
            'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY', 'AI_REVIEW_ENABLED', 'OPENROUTER_ENABLED', 'OPENAI_API_KEY',
            'GOOGLE_AI_STUDIO_API_KEY', 'CUSTOM_OPENAI_ENABLED', 'AI_GATEWAY_INSTALLATION_ID',
            'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__AI_GATEWAY')


class ClientNeverRaisesTests(unittest.TestCase):

    def client(self, fake):
        from services.ai_gateway_client import AiGatewayClient
        return AiGatewayClient(fake.url, KEY, installation_id=INSTALLATION_ID, version='1', sleep=lambda seconds: None)

    def chat_with(self, answer):
        """The outcome of one `chat()` against a gateway that answers `answer`, or the exception class that left it."""
        with FakeGateway() as fake:
            fake.script(answer)
            with self.client(fake) as client:
                try:
                    return client.chat('PROMPT-ONE', flow='review', subject='finding:1')
                except Exception as exc:  # noqa: BLE001 -- the point of the test
                    return type(exc).__name__

    def test_a_moment_at_the_edge_of_the_calendar_is_not_an_exception(self):
        from services.ai_gateway_client import parse_moment
        raised = {}
        for value in EDGE_MOMENTS:
            try:
                parse_moment(value)
            except Exception as exc:  # noqa: BLE001
                raised[value] = type(exc).__name__
        self.assertEqual(raised, {})

    def test_a_good_answer_with_an_unreadable_reset_header_is_still_a_reply(self):
        from services.ai_gateway_client import GatewayReply
        outcomes = {value: self.chat_with(completion(headers={'X-Secops-AI-Resets-At': value}))
                    for value in EDGE_MOMENTS}
        self.assertEqual({value: type(outcome) for value, outcome in outcomes.items()},
                         {value: GatewayReply for value in EDGE_MOMENTS})

    def test_an_error_with_an_unreadable_reset_time_is_still_a_refusal(self):
        from services.ai_gateway_client import GatewayRefusal
        outcomes = {value: self.chat_with(error(429, 'limit_reached', resets_at=value)) for value in EDGE_MOMENTS}
        self.assertEqual({value: type(outcome) for value, outcome in outcomes.items()},
                         {value: GatewayRefusal for value in EDGE_MOMENTS})
        self.assertEqual({outcome.code for outcome in outcomes.values()}, {'limit_reached'})


class ProviderRobustnessTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls._env = patch.dict(os.environ, {})
        cls._env.start()
        for key in OWN_KEYS:
            os.environ.pop(key, None)
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()
        cls._env.stop()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._cleanup)
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.fake = FakeGateway()
        self.fake.__enter__()
        self.addCleanup(self.fake.__exit__, None, None, None)
        from services import ai_gateway_service
        ai_gateway_service.reset_state()
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENROUTER_ENABLED', '0')
        self.settings.set('INTEL_FEED_URL', self.fake.url)
        self.settings.set('INTEL_FEED_LICENCE_KEY', KEY, is_secret=True)
        self.settings.set('AI_GATEWAY_ENABLED', '1')
        self.settings.set('AI_GATEWAY_ACKNOWLEDGED_AT', datetime.now(timezone.utc).isoformat())
        self.settings.set('AI_GATEWAY_NOTICE_VERSION', str(ai_gateway_service.NOTICE_VERSION))
        from models import SystemSetting
        self.db.session.add(SystemSetting(key='AI_GATEWAY_INSTALLATION_ID', value=INSTALLATION_ID, is_secret=False))
        self.db.session.commit()
        self.forget()

    def _cleanup(self):
        from models import AuditLog, SystemSetting
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(OWN_KEYS)).delete(synchronize_session=False)
        self.db.session.query(AuditLog).filter(AuditLog.action.like('ai_gateway_%')).delete(synchronize_session=False)
        self.db.session.commit()
        from services import ai_gateway_service
        ai_gateway_service.reset_state()
        self.db.session.remove()
        self.ctx.pop()

    def forget(self):
        from flask import g
        g.pop('_settings_request_memo', None)

    def dispatch(self, prompt='PROMPT-ONE'):
        from services.ai_review_service import _dispatch_llm
        self.forget()
        return _dispatch_llm(prompt, flow='AUTO_TRIAGE')

    def cooldown(self):
        from services.ai_review_service import get_quota_cooldown_until
        self.forget()
        return get_quota_cooldown_until('AI_GATEWAY')

    # -- finding 2 ---------------------------------------------------------------------------------------------

    def test_an_unreadable_reset_header_does_not_cost_the_review(self):
        self.fake.script(completion(headers={'X-Secops-AI-Resets-At': EDGE_MOMENTS[1]}))
        try:
            result = self.dispatch()
        except Exception as exc:  # noqa: BLE001
            self.fail(f'_dispatch_llm raised {type(exc).__name__}: a valid, paid answer was lost')
        self.assertEqual(result.verdict, 'confirmed')

    # -- finding 3 ---------------------------------------------------------------------------------------------

    def test_a_short_pause_does_not_replace_a_long_one(self):
        from services.ai_review_service import _request_gateway
        resets = (datetime.now(timezone.utc) + timedelta(days=20)).strftime('%Y-%m-%dT%H:%M:%SZ')
        self.fake.script(error(429, 'limit_reached', resets_at=resets),
                         error(402, 'licence_inactive', reason='unpaid', since='2026-01-01'))
        _request_gateway('PROMPT-ONE', flow='triage', subject='finding:1')
        long_pause = self.cooldown()
        self.assertGreater(long_pause, datetime.now(timezone.utc) + timedelta(days=19))
        # a second request, sent before the first answer came back, is refused for another reason
        _request_gateway('PROMPT-TWO', flow='triage', subject='finding:2')
        self.assertGreaterEqual(self.cooldown(), long_pause,
                                'a one hour pause replaced a pause that lasts until the licence period resets')

    # -- finding 4 ---------------------------------------------------------------------------------------------

    def test_the_recorded_model_fits_the_column_it_is_saved_in(self):
        from models.dashboard import AIReview
        self.fake.script(completion(model='vendor/' + 'm' * 140))
        result = self.dispatch()
        self.assertEqual(result.verdict, 'confirmed')
        self.assertLessEqual(len(result.routing_detail), AIReview.model_used.type.length,
                             'the model name the gateway reports is longer than ai_review.model_used')


if __name__ == '__main__':
    unittest.main()
