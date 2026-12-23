"""INT-06 part G: the AI gateway as the fourth AI review provider (`services/ai_review_service.py`), against a local
fake gateway (`tests/ai_gateway_fake.py`). No real address, no real key.

- Off, the chain is the three it always was: nothing is sent, the cache key and the gate are what they were.
- On, it answers like any provider (the verdict, the model as `ai-gateway:<model>`), in its priority place (40), with
  the Idempotency-Key of the review (the subject the call site named) and the flow of the application's flow.
- A refusal that pauses (`limit_reached`, `licence_inactive`, `fair_use_exceeded`) writes the gateway's own cooldown
  until the time the gateway named; with no other provider the review waits (`ai_gateway_paused`) instead of failing;
  with one, that provider is still tried. The other providers' cooldowns are unchanged.
- Three failures in a row open the breaker for ten minutes; a good answer resets it.
- A refusal that never reached a model costs the token budget nothing.
- The parser builder's `raw_completion` is the gateway's `parser_builder` flow.
- INT-06 K3 a: the licence's AI review count (`licence_usage_service.GatewayReviewMeter`) is taken only on the gateway
  path, once per review, and settled with the gateway's answer (its usage headers set the count, a failure gives it
  back); a review through the customer's own key never touches it; a full count skips the gateway like its own
  `limit_reached` (the next provider is still asked; alone, the review is a `licence_limit` stop), and the cheap look
  closes only the gateway. The counter's arithmetic is in tests/test_prod_05_limits.py.
"""
import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from tests import pg_support
from tests.ai_gateway_fake import INSTALLATION_ID, KEY, Answer, FakeGateway, completion, error

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

OWN_KEYS = ('AI_GATEWAY_ENABLED', 'AI_GATEWAY_ACKNOWLEDGED_AT', 'AI_GATEWAY_NOTICE_VERSION', 'AI_GATEWAY_PRIORITY',
            'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY', 'AI_REVIEW_ENABLED', 'OPENROUTER_ENABLED', 'OPENAI_API_KEY',
            'OPENROUTER_PRIORITY', 'GOOGLE_AI_STUDIO_API_KEY', 'CUSTOM_OPENAI_ENABLED')
COOLDOWN_KEYS = ('AI_REVIEW_QUOTA_COOLDOWN_UNTIL__AI_GATEWAY', 'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__OPENROUTER',
                 'AI_REVIEW_QUOTA_COOLDOWN_UNTIL', 'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__GOOGLE_AI_STUDIO')
OPENROUTER_KEY = 'fake-openrouter-keyxxxxxxxx'


class _Case(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls._env = patch.dict(os.environ, {})
        cls._env.start()
        for key in OWN_KEYS + COOLDOWN_KEYS:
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
        self.settings = self.app.config['SETTINGS_SERVICE']
        self._clean()
        self.fake = FakeGateway()
        self.fake.__enter__()
        self.addCleanup(self.fake.__exit__, None, None, None)
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENROUTER_ENABLED', '0')       # the gateway alone, unless a test turns another on

    def tearDown(self):
        self._clean()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import AuditLog, SystemSetting
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.in_(OWN_KEYS + COOLDOWN_KEYS + ('AI_GATEWAY_INSTALLATION_ID',))).delete(
            synchronize_session=False)
        self.db.session.query(AuditLog).filter(AuditLog.action.like('ai_gateway_%')).delete(synchronize_session=False)
        self.db.session.commit()
        from services import ai_gateway_service
        ai_gateway_service.reset_state()
        self.forget()

    def forget(self):
        from flask import g
        g.pop('_settings_request_memo', None)

    # -- helpers ------------------------------------------------------------------------------------------------

    def turn_on(self, *, priority=None):
        self.settings.set('INTEL_FEED_URL', self.fake.url)
        self.settings.set('INTEL_FEED_LICENCE_KEY', KEY, is_secret=True)
        self.settings.set('AI_GATEWAY_ENABLED', '1')
        self.settings.set('AI_GATEWAY_ACKNOWLEDGED_AT', datetime.now(timezone.utc).isoformat())
        from services import ai_gateway_service as service
        self.settings.set('AI_GATEWAY_NOTICE_VERSION', str(service.NOTICE_VERSION))
        if priority is not None:
            self.settings.set('AI_GATEWAY_PRIORITY', str(priority))
        self.use_installation_id()
        self.forget()

    def use_installation_id(self):
        from models import SystemSetting
        self.db.session.add(SystemSetting(key='AI_GATEWAY_INSTALLATION_ID', value=INSTALLATION_ID, is_secret=False))
        self.db.session.commit()

    def with_openrouter(self, priority=10):
        self.settings.set('OPENROUTER_ENABLED', '1')
        self.settings.set('OPENAI_API_KEY', OPENROUTER_KEY, is_secret=True)
        self.settings.set('OPENROUTER_PRIORITY', str(priority))
        self.forget()

    def openrouter_answers(self, verdict='confirmed'):
        from services.ai_review_service import LLMReviewResult
        result = LLMReviewResult(verdict, 'Looks real', 'z-ai/example-model') if verdict else LLMReviewResult(None, None)
        return patch('services.ai_review_service._call_openrouter', return_value=result)

    def dispatch(self, prompt='PROMPT-ONE', flow='AUTO_TRIAGE', **kwargs):
        from services.ai_review_service import _dispatch_llm
        self.forget()
        return _dispatch_llm(prompt, flow=flow, **kwargs)

    def cooldown(self):
        from services.ai_review_service import get_quota_cooldown_until
        self.forget()
        return get_quota_cooldown_until('AI_GATEWAY')

    def audit(self, action):
        from models import AuditLog
        return AuditLog.query.filter(AuditLog.action == action).all()


class OffMeansTodayTests(_Case):

    def test_off_the_chain_has_no_gateway_and_nothing_is_sent(self):
        from services import ai_review_service as service
        self.settings.set('INTEL_FEED_URL', self.fake.url)
        self.settings.set('INTEL_FEED_LICENCE_KEY', KEY, is_secret=True)
        self.forget()
        self.assertFalse(service._gateway_usable(self.settings))
        self.assertEqual(service._provider_settings(self.settings)['providers'], [])
        result = self.dispatch()
        self.assertIsNone(result.verdict)
        self.assertNotIn('ai_gateway_paused', result.metadata)
        self.assertEqual(self.fake.seen, [])
        self.assertFalse(service.should_trigger_ai_review())

    def test_off_the_cache_key_is_the_one_it_always_was(self):
        from services import ai_review_service as service
        self.with_openrouter()
        self.forget()
        off = service._provider_config_fingerprint(flow='AUTO_TRIAGE')
        self.assertFalse([k for k in off if k.startswith('gateway')])
        self.turn_on()
        on = service._provider_config_fingerprint(flow='AUTO_TRIAGE')
        self.assertEqual({k: v for k, v in on.items() if not k.startswith('gateway')}, off)
        self.assertEqual((on['gateway_enabled'], on['gateway_host']), ('1', self.fake.url.split('/')[2]))
        self.assertNotIn(KEY, json.dumps(on, default=str))

    def test_switched_on_without_the_acceptance_is_not_used(self):
        from services import ai_review_service as service
        self.turn_on()
        self.settings.set('AI_GATEWAY_NOTICE_VERSION', '0')
        self.forget()
        self.assertFalse(service._gateway_usable(self.settings))
        self.dispatch()
        self.assertEqual(self.fake.seen, [])

    def test_the_other_providers_cooldown_is_what_it_was(self):
        from services import ai_review_service as service
        service._set_quota_cooldown('quota exhausted')              # the old single-argument form: OpenRouter
        service._set_quota_cooldown('GOOGLE_AI_STUDIO', 'x')
        self.forget()
        for provider in ('OPENROUTER', 'GOOGLE_AI_STUDIO'):
            until = service.get_quota_cooldown_until(provider)
            self.assertAlmostEqual((until - datetime.now(timezone.utc)).total_seconds(),
                                   service.AI_REVIEW_QUOTA_COOLDOWN_MINUTES * 60, delta=30)
        self.assertIsNone(service.get_quota_cooldown_until('AI_GATEWAY'))

    def test_describe_model_used_knows_the_gateway(self):
        from services.ai_review_service import describe_model_used
        self.assertEqual(describe_model_used('ai-gateway:example-vendor/model-a')['provider'], 'AI gateway')
        self.assertEqual(describe_model_used('ai-gateway:example-vendor/model-a')['model'], 'model-a')


class AnswerTests(_Case):

    def test_a_good_answer_is_a_verdict_from_the_gateway(self):
        self.turn_on()
        result = self.dispatch()
        self.assertEqual(result.verdict, 'confirmed')
        self.assertEqual(result.routing_detail, 'ai-gateway:example-vendor/model-a')
        (seen,) = self.fake.seen
        self.assertEqual(seen.json()['max_tokens'], 6000)
        self.assertEqual(seen.json()['messages'][0]['content'], 'PROMPT-ONE')

    def test_the_gateway_flow_follows_the_application_flow(self):
        from services.ai_gateway_protocol import GATEWAY_FLOW_OF_APP_FLOW
        from services.ai_review_service import _gateway_flow_of
        self.turn_on()
        self.fake.script(completion(json.dumps(dict(json.loads(completion().body['choices'][0]['message']['content']),
                                                    assessment='uphold_false_positive'))))
        self.dispatch(flow='AUTO_TRIAGE')
        self.dispatch(flow='false_p')
        self.assertEqual([s.headers['x-secops-flow'] for s in self.fake.chats], ['triage', 'review'])
        for app_flow, gateway_flow in GATEWAY_FLOW_OF_APP_FLOW.items():
            self.assertEqual(_gateway_flow_of(app_flow), gateway_flow)
        self.assertEqual(_gateway_flow_of('something_new'), 'review')      # counted: the safe side for the limit

    def test_the_idempotency_key_names_the_review_and_is_stable(self):
        from services.ai_gateway_protocol import idempotency_key
        from services.ai_review_service import _review_subject
        self.turn_on()
        with _review_subject('finding:4242'):
            self.dispatch('PROMPT-ONE')
            self.dispatch('PROMPT-ONE')
            self.dispatch('PROMPT-TWO')
        self.dispatch('PROMPT-ONE')
        keys = [s.headers['idempotency-key'] for s in self.fake.chats]
        self.assertEqual(keys[0], idempotency_key(INSTALLATION_ID, 'triage', 'finding:4242', 'PROMPT-ONE'))
        self.assertEqual(keys[0], keys[1])
        self.assertEqual(keys[2], idempotency_key(INSTALLATION_ID, 'triage', 'finding:4242', 'PROMPT-TWO'))
        self.assertEqual(keys[3], idempotency_key(INSTALLATION_ID, 'triage', 'adhoc', 'PROMPT-ONE'))
        self.assertEqual(len(set(keys)), 3)

    def test_call_llm_passes_the_subject_through_the_budget_layer(self):
        from services.ai_gateway_protocol import idempotency_key
        from services.ai_review_service import _call_llm, _review_subject
        self.turn_on()
        self.forget()
        with _review_subject('finding:77'):
            verdict, reasoning, model_used = _call_llm('PROMPT-ONE', project_id=None, prompt_version='v-test',
                                                       evidence_fingerprint='fp-1', flow='AUTO_TRIAGE')
        self.assertEqual((verdict, model_used), ('confirmed', 'ai-gateway:example-vendor/model-a'))
        self.assertEqual(self.fake.chats[0].headers['idempotency-key'],
                         idempotency_key(INSTALLATION_ID, 'triage', 'finding:77', 'PROMPT-ONE'))

    def test_a_bad_verdict_text_is_not_a_verdict(self):
        self.turn_on()
        self.fake.script(completion('this is not json'))
        self.assertEqual(self.dispatch().verdict, 'needs_review')      # never actionable, as for every provider

    def test_the_priority_decides_who_is_asked_first(self):
        self.with_openrouter(priority=10)
        self.turn_on()                                           # 40: after OpenRouter
        with self.openrouter_answers() as openrouter:
            result = self.dispatch()
        self.assertIn('z-ai/example-model', result.routing_detail)
        self.assertEqual(self.fake.seen, [])
        openrouter.assert_called_once()
        self.settings.set('AI_GATEWAY_PRIORITY', '5')
        with self.openrouter_answers() as openrouter:
            result = self.dispatch()
        self.assertEqual(result.routing_detail, 'ai-gateway:example-vendor/model-a')
        openrouter.assert_not_called()

    def test_a_failing_customer_provider_falls_over_to_the_gateway(self):
        self.with_openrouter()
        self.turn_on()
        with self.openrouter_answers(verdict=None):
            result = self.dispatch()
        self.assertEqual(result.verdict, 'confirmed')
        self.assertEqual(len(self.fake.chats), 1)


class PauseTests(_Case):

    def test_a_limit_pauses_the_gateway_and_the_review_waits(self):
        from services.ai_review_service import should_trigger_ai_review
        self.turn_on()
        self.assertTrue(should_trigger_ai_review())
        self.fake.script(error(429, 'limit_reached', resets_at='2099-02-01T00:00:00Z'))
        result = self.dispatch()
        self.assertIsNone(result.verdict)
        self.assertEqual(result.metadata['ai_gateway_paused'], 'limit_reached')
        # 2099 is beyond the 35 day cap, so the pause is the cap (the near case is the next test)
        self.assertAlmostEqual((self.cooldown() - datetime.now(timezone.utc)).total_seconds(), 35 * 86400, delta=60)
        self.assertFalse(should_trigger_ai_review())           # nothing else to ask, so nothing is marked failed
        self.assertEqual(len(self.audit('ai_gateway_limit_reached')), 1)
        self.assertEqual(len(self.fake.chats), 1)

    def test_the_pause_ends_at_the_reset_when_it_is_near(self):
        self.turn_on()
        resets = (datetime.now(timezone.utc) + timedelta(days=3)).replace(microsecond=0)
        self.fake.script(error(429, 'limit_reached', resets_at=resets.strftime('%Y-%m-%dT%H:%M:%SZ')))
        self.dispatch()
        self.assertEqual(self.cooldown(), resets)

    def test_a_pause_beyond_35_days_is_cut_and_one_without_a_time_is_an_hour(self):
        from services import ai_gateway_service as service
        from services.ai_gateway_client import GatewayRefusal
        now = datetime(2026, 10, 11, 12, 0, tzinfo=timezone.utc)
        far = GatewayRefusal('limit_reached', 429, resets_at=now + timedelta(days=400))
        self.assertEqual(service.pause_for(far, now=now), (now + timedelta(days=35), 'limit_reached'))
        self.assertEqual(service.pause_for(GatewayRefusal('limit_reached', 429), now=now)[0], now + timedelta(hours=1))
        past = GatewayRefusal('limit_reached', 429, resets_at=now - timedelta(days=1))
        self.assertEqual(service.pause_for(past, now=now)[0], now + timedelta(hours=1))

    def test_each_code_has_its_pause(self):
        from services import ai_gateway_service as service
        from services.ai_gateway_client import GatewayRefusal
        now = datetime(2026, 10, 11, 12, 0, tzinfo=timezone.utc)
        hour = now + timedelta(hours=1)
        for code in ('licence_inactive', 'key_rejected', 'right_missing', 'https_required', 'not_found',
                     'method_not_allowed', 'redirect'):
            self.assertEqual(service.pause_for(GatewayRefusal(code), now=now)[0], hour, code)
        self.assertEqual(service.pause_for(GatewayRefusal('fair_use_exceeded', 429), now=now)[0],
                         datetime(2026, 10, 12, tzinfo=timezone.utc))
        for code in ('rate_limited', 'too_large', 'bad_request'):
            self.assertEqual(service.note_outcome(GatewayRefusal(code), now=now), (None, None), code)

    def test_an_inactive_licence_pauses_for_an_hour_and_the_review_waits(self):
        self.turn_on()
        self.fake.script(error(402, 'licence_inactive', reason='unpaid'))
        result = self.dispatch()
        self.assertEqual(result.metadata['ai_gateway_paused'], 'licence_inactive')
        self.assertAlmostEqual((self.cooldown() - datetime.now(timezone.utc)).total_seconds(), 3600, delta=30)
        self.assertEqual(self.audit('ai_gateway_limit_reached'), [])

    def test_a_refused_key_pauses_for_an_hour_but_the_review_fails_normally(self):
        self.turn_on()
        self.fake.script(error(401, 'key_rejected'))
        result = self.dispatch()
        self.assertIsNone(result.verdict)
        self.assertNotIn('ai_gateway_paused', result.metadata)
        self.assertAlmostEqual((self.cooldown() - datetime.now(timezone.utc)).total_seconds(), 3600, delta=30)

    def test_with_another_provider_that_one_is_still_asked_and_the_review_does_not_wait(self):
        self.with_openrouter()
        self.turn_on(priority=5)
        self.fake.script(error(429, 'limit_reached', resets_at='2099-02-01T00:00:00Z'))
        with self.openrouter_answers() as openrouter:
            result = self.dispatch()
        self.assertEqual(result.verdict, 'confirmed')
        self.assertNotIn('ai_gateway_paused', result.metadata)
        openrouter.assert_called_once()
        self.assertIsNotNone(self.cooldown())
        from services.ai_review_service import get_quota_cooldown_until
        self.forget()
        self.assertIsNone(get_quota_cooldown_until('OPENROUTER'))     # the other provider is not paused by it

    def test_a_paused_gateway_is_not_asked_again(self):
        self.turn_on()
        self.fake.script(error(429, 'limit_reached', resets_at='2099-02-01T00:00:00Z'))
        self.dispatch()
        self.dispatch()
        self.assertEqual(len(self.fake.chats), 1)

    def test_the_audit_row_is_written_once_per_pause_not_per_review(self):
        from services.ai_review_service import _pause_gateway
        from services.ai_gateway_client import GatewayRefusal
        self.turn_on()
        until = datetime(2099, 2, 1, tzinfo=timezone.utc)
        refusal = GatewayRefusal('limit_reached', 429, resets_at=until)
        _pause_gateway(refusal, until, 'limit_reached')
        self.forget()
        _pause_gateway(refusal, until, 'limit_reached')              # a second worker, the pause already in force
        self.assertEqual(len(self.audit('ai_gateway_limit_reached')), 1)
        row = self.audit('ai_gateway_limit_reached')[0]
        self.assertEqual(row.actor_type, 'system')

    def test_a_licence_at_its_limit_is_known_from_the_last_numbers_and_nothing_is_sent(self):
        from services import ai_gateway_service as service
        from services.ai_gateway_client import GatewayUsage
        from services.ai_review_service import should_trigger_ai_review
        self.turn_on()
        soon = datetime.now(timezone.utc) + timedelta(days=2)
        service.remember_usage(GatewayUsage(used=100, limit=100, period='month', resets_at=soon))
        self.assertTrue(service.limit_exhausted())
        self.assertFalse(should_trigger_ai_review())
        self.dispatch()
        self.assertEqual(self.fake.seen, [])

    def test_stale_or_hopeful_numbers_do_not_refuse_anything(self):
        from services import ai_gateway_service as service
        from services.ai_gateway_client import GatewayUsage
        self.turn_on()
        soon = datetime.now(timezone.utc) + timedelta(days=2)
        service.remember_usage(GatewayUsage(used=100, limit=100, period='month', resets_at=soon),
                               now=datetime.now(timezone.utc) - timedelta(minutes=5))
        self.assertFalse(service.limit_exhausted())                  # older than the mirror's minute: the gateway decides
        service.remember_usage(GatewayUsage(used=99, limit=100, period='month', resets_at=soon))
        self.assertFalse(service.limit_exhausted())
        service.remember_usage(GatewayUsage(used=100, limit=None, period=None, resets_at=None))
        self.assertFalse(service.limit_exhausted())
        service.remember_usage(GatewayUsage(used=100, limit=100, period='month',
                                            resets_at=datetime.now(timezone.utc) - timedelta(days=1)))
        self.assertFalse(service.limit_exhausted())                  # the period already reset

    def test_a_good_answer_that_uses_up_the_limit_stops_the_next_review_before_it_is_sent(self):
        self.turn_on()
        last = completion(headers={'X-Secops-AI-Used': '100', 'X-Secops-AI-Limit': '100',
                                   'X-Secops-AI-Resets-At': (datetime.now(timezone.utc) + timedelta(days=2)).strftime(
                                       '%Y-%m-%dT%H:%M:%SZ')})
        self.fake.script(last)
        self.assertEqual(self.dispatch().verdict, 'confirmed')
        self.dispatch()
        self.assertEqual(len(self.fake.chats), 1)


class BreakerTests(_Case):

    def test_three_failures_in_a_row_open_it_for_ten_minutes(self):
        self.turn_on()
        self.fake.script(error(503, 'unavailable'), error(503, 'unavailable'), error(503, 'unavailable'))
        for _ in range(2):
            self.dispatch()
            self.assertIsNone(self.cooldown())
        result = self.dispatch()
        self.assertNotIn('ai_gateway_paused', result.metadata)       # a broken gateway is a failure, not a wait
        self.assertAlmostEqual((self.cooldown() - datetime.now(timezone.utc)).total_seconds(), 600, delta=30)
        self.dispatch()
        self.assertEqual(len(self.fake.chats), 3)

    def test_a_good_answer_resets_the_count(self):
        self.turn_on()
        self.fake.script(error(503, 'unavailable'), error(502, 'upstream_failed'), completion(),
                         error(503, 'unavailable'), error(503, 'unavailable'))
        for _ in range(5):
            self.dispatch()
        self.assertIsNone(self.cooldown())

    def test_an_unreachable_gateway_counts_and_a_rate_limit_does_not(self):
        from services import ai_gateway_service as service
        from services.ai_gateway_client import GatewayRefusal
        for _ in range(2):
            self.assertEqual(service.note_outcome(GatewayRefusal('unreachable')), (None, None))
        for _ in range(5):
            self.assertEqual(service.note_outcome(GatewayRefusal('rate_limited')), (None, None))
        until, why = service.note_outcome(GatewayRefusal('unreachable'))
        self.assertIsNotNone(until)
        self.assertEqual(why, 'unavailable_in_a_row')

    def test_a_rate_limit_is_waited_for_inside_the_client_and_the_review_succeeds(self):
        self.turn_on()
        self.fake.script(error(429, 'rate_limited', headers={'Retry-After': '1'}), completion())
        with patch('services.ai_gateway_client.time.sleep') as slept:
            result = self.dispatch()
        self.assertEqual(result.verdict, 'confirmed')
        slept.assert_called_once_with(1)
        keys = {s.headers['idempotency-key'] for s in self.fake.chats}
        self.assertEqual(len(self.fake.chats), 2)
        self.assertEqual(len(keys), 1)


class BudgetTests(_Case):

    def test_a_refusal_that_never_reached_a_model_costs_nothing(self):
        self.turn_on()
        spent = []
        self.fake.script(error(429, 'limit_reached', resets_at='2099-02-01T00:00:00Z'))
        self.dispatch(admit=lambda tokens: True, settle_attempt=spent.append)
        self.assertEqual(spent, [0])

    def test_a_server_failure_is_counted_like_the_other_providers_failures(self):
        self.turn_on()
        spent = []
        self.fake.script(error(503, 'unavailable'))
        self.dispatch(admit=lambda tokens: True, settle_attempt=spent.append)
        self.assertEqual(len(spent), 1)
        self.assertGreater(spent[0], 0)

    def test_the_gateway_is_not_called_when_the_budget_has_no_room(self):
        self.turn_on()
        result = self.dispatch(admit=lambda tokens: False)
        self.assertIsNone(result.verdict)
        self.assertEqual(self.fake.seen, [])

    def test_a_good_answer_settles_with_the_tokens_the_gateway_reported(self):
        self.turn_on()
        spent = []
        self.fake.script(completion(total_tokens=4321))
        self.dispatch(admit=lambda tokens: True, settle_attempt=spent.append)
        self.assertEqual(spent, [4321])


class ParserBuilderTests(_Case):

    def test_raw_completion_is_the_parser_builder_flow_and_never_counted(self):
        from services.ai_gateway_protocol import idempotency_key
        from services.ai_review_service import raw_completion
        self.turn_on()
        self.forget()
        self.fake.script(completion('PROPOSAL TEXT'))
        text, model = raw_completion('Write a parser.', flow='parser_builder', max_tokens=1234)
        self.assertEqual((text, model), ('PROPOSAL TEXT', 'ai-gateway:example-vendor/model-a'))
        (seen,) = self.fake.chats
        self.assertEqual(seen.headers['x-secops-flow'], 'parser_builder')
        self.assertEqual(seen.json()['max_tokens'], 1234)
        self.assertEqual(seen.headers['idempotency-key'],
                         idempotency_key(INSTALLATION_ID, 'parser_builder', 'parser_builder:adhoc', 'Write a parser.'))

    def test_a_refused_gateway_is_not_a_reply_and_the_next_provider_is_tried(self):
        from services.ai_review_service import RawCompletion, raw_completion
        self.with_openrouter(priority=50)
        self.turn_on(priority=5)
        self.fake.script(error(429, 'limit_reached', resets_at='2099-02-01T00:00:00Z'))
        reply = type('Reply', (), {'content': 'FROM OPENROUTER', 'finish_reason': 'stop', 'total_tokens': 10,
                                   'routing_detail': None, 'model': None})()
        self.forget()
        with patch('services.ai_review_service._request_openrouter', return_value=reply):
            result = raw_completion('Write a parser.', flow='parser_builder')
        self.assertIsInstance(result, RawCompletion)
        self.assertEqual(result.text, 'FROM OPENROUTER')
        self.assertIsNotNone(self.cooldown())

    def test_with_only_a_paused_gateway_the_parser_builder_has_no_provider(self):
        from services.parser_builder_service import _cooldown_until
        self.turn_on()
        self.fake.script(error(429, 'limit_reached', resets_at='2099-02-01T00:00:00Z'))
        self.dispatch()
        self.assertEqual(_cooldown_until(), self.cooldown())


class LicenceCountTests(_Case):
    """INT-06 K3 a, the wiring: which calls reach the licence's count. `reserve_ai_review` is replaced by a recorder, so
    no licence is needed here; the counter itself is tested in tests/test_prod_05_limits.py."""

    def setUp(self):
        super().setUp()
        import uuid
        from unittest.mock import MagicMock
        self.tag = uuid.uuid4().hex                                    # the review cache outlives a test
        self.count = MagicMock(name='AiReviewCount')
        self.count.mirror.return_value = True
        patcher = patch('services.licence_usage_service.reserve_ai_review', return_value=self.count)
        self.reserve = patcher.start()
        self.addCleanup(patcher.stop)

    def review(self, prompt='PROMPT'):
        from services.ai_review_service import _call_llm
        self.forget()
        return _call_llm(f'{self.tag} {prompt}', project_id=None, prompt_version='v-test',
                         evidence_fingerprint='fp-k3a', flow='AUTO_TRIAGE')

    def limit(self):
        from services.licence_usage_service import AiReviewLimit
        return AiReviewLimit(count=3, period='month', key='month:2026-10', licence_id='LIC-K3A', resets_on=None)

    def test_a_review_through_the_customers_own_key_never_touches_the_count(self):
        self.with_openrouter()
        with self.openrouter_answers():
            verdict, _, model_used = self.review()
        self.assertEqual(verdict, 'confirmed')
        self.assertTrue(model_used.startswith('openrouter:'), model_used)
        self.reserve.assert_not_called()
        self.assertEqual(self.fake.seen, [])

    def test_a_gateway_review_is_taken_once_and_set_from_the_usage_headers(self):
        self.turn_on()
        verdict, _, model_used = self.review()
        self.assertEqual((verdict, model_used), ('confirmed', 'ai-gateway:example-vendor/model-a'))
        self.reserve.assert_called_once()
        (usage,), _ = self.count.mirror.call_args
        self.assertEqual((usage.used, usage.limit, usage.period), (5, 100, 'month'))   # the fake's headers
        self.count.release.assert_not_called()

    def test_a_failover_from_the_customers_key_to_the_gateway_is_taken_once(self):
        self.with_openrouter(priority=10)
        self.turn_on()
        with self.openrouter_answers(verdict=None) as own:
            verdict, _, _ = self.review()
        self.assertEqual(verdict, 'confirmed')
        own.assert_called_once()
        self.reserve.assert_called_once()

    def test_a_failed_gateway_call_gives_the_count_back(self):
        self.turn_on()
        self.fake.script(error(502, 'upstream_failed'))
        verdict, _, _ = self.review()
        self.assertIsNone(verdict)
        self.reserve.assert_called_once()
        self.count.release.assert_called_once()
        self.count.mirror.assert_not_called()
        self.count.confirm.assert_not_called()

    def test_a_key_the_gateway_counted_already_gives_ours_back(self):
        """A retry of a review the gateway counted (422 for its Idempotency-Key) is not counted a second time."""
        self.turn_on()
        self.fake.script(error(422, 'bad_request', field='Idempotency-Key'))
        self.review()
        self.count.release.assert_called_once()
        self.count.mirror.assert_not_called()

    def test_a_served_answer_without_headers_keeps_the_count(self):
        self.turn_on()
        bare = completion()
        bare.headers = {'X-Request-Id': 'gw_0123456789ab'}
        self.fake.script(bare)
        verdict, _, _ = self.review()
        self.assertEqual(verdict, 'confirmed')
        self.count.mirror.assert_not_called()
        self.count.confirm.assert_called_once()
        self.count.release.assert_not_called()

    def test_a_limit_reached_answer_is_mirrored_not_given_back(self):
        self.turn_on()
        self.fake.script(error(429, 'limit_reached', resets_at='2099-02-01T00:00:00Z',
                               headers={'X-Secops-AI-Used': '100', 'X-Secops-AI-Limit': '100',
                                        'X-Secops-AI-Period': 'month'}))
        result = self.review()
        self.assertEqual(result.metadata.get('ai_gateway_paused'), 'limit_reached')
        (usage,), _ = self.count.mirror.call_args
        self.assertEqual(usage.used, 100)
        self.count.release.assert_not_called()

    def test_a_full_count_skips_the_gateway_and_the_customers_key_still_answers(self):
        from services import licence_usage_service as usage
        self.with_openrouter(priority=50)
        self.turn_on(priority=5)
        self.reserve.side_effect = usage.AiReviewLimitReached(self.limit())
        with self.openrouter_answers() as own:
            result = self.review()
        self.assertEqual(result.verdict, 'confirmed')
        own.assert_called_once()
        self.assertEqual(self.fake.seen, [])
        self.assertNotIn('licence_limit', result.metadata)

    def test_with_the_gateway_alone_a_full_count_is_a_licence_limit_stop(self):
        from services import licence_usage_service as usage
        self.turn_on()
        self.reserve.side_effect = usage.AiReviewLimitReached(self.limit())
        result = self.review()
        self.assertIsNone(result.verdict)
        self.assertEqual(result.metadata.get('licence_limit'), 'reached')
        self.assertNotIn('ai_gateway_paused', result.metadata)
        self.assertEqual(self.fake.seen, [])
        self.reserve.side_effect = usage.AiReviewLimitUnavailable()
        self.assertEqual(self.review('another').metadata.get('licence_limit'), 'unavailable')
        self.assertEqual(self.fake.seen, [])

    def test_the_cheap_look_closes_the_gateway_only(self):
        from services.ai_review_service import _gateway_usable, should_trigger_ai_review
        self.turn_on()
        with patch('services.licence_usage_service.gateway_cap_reached', return_value=True):
            self.forget()
            self.assertFalse(_gateway_usable(self.settings))
            self.assertFalse(should_trigger_ai_review(), 'the gateway alone, at the licence limit')
            self.with_openrouter()
            self.assertTrue(should_trigger_ai_review(), 'the customer\'s own key is not limited by the licence')
        self.forget()
        self.assertTrue(_gateway_usable(self.settings))

    def test_without_the_licence_flag_the_cheap_look_reads_nothing_of_the_gateway(self):
        from services import ai_gateway_service
        from services.ai_review_service import _gateway_usable
        self.turn_on()
        with patch.object(ai_gateway_service, 'last_usage', wraps=ai_gateway_service.last_usage) as looked:
            self.assertTrue(_gateway_usable(self.settings))
        # `limit_exhausted` reads the remembered numbers once; the licence cap adds no second read without the flag.
        self.assertEqual(looked.call_count, 1)


class BatchPathTests(_Case):

    def test_a_paused_gateway_keeps_the_auto_triage_row_as_failed_with_the_pause_reason(self):
        from datetime import date

        from models.dashboard import AIReview
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        from services import ai_review_service as service
        pt = NativeProduct(name='G06 type')
        self.db.session.add(pt)
        self.db.session.flush()
        project = NativeProject(name='G06 project', prod_type_id=pt.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='dev', product_id=project.id)
        tool = NativeScanTool(name='G06 tool')
        self.db.session.add_all([env, tool])
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today(), commit_hash='0f1e2d3c4b5a')
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title='SQLi', severity='High', date=date.today(), file_path='app.py',
                                line=10, active=True, risk_level='medium')
        self.db.session.add(finding)
        self.db.session.flush()
        self.db.session.add(AIReview(finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                                     user_name='AI-Review-Bot', verdict='pending', reasoning='...', reverted=False))
        self.db.session.commit()
        self.turn_on()
        paused = service.LLMReviewResult(None, None, None, {'ai_gateway_paused': 'limit_reached'})
        with patch.object(service, '_call_llm', return_value=paused), \
                patch.object(self.app.config['GITLAB_SERVICE'], 'get_file_content', return_value="print('hello')"), \
                patch.object(self.app.config['DOJO_SERVICE'], 'resolve_gitlab_path', return_value='group/proj-a'):
            result = service._review_one_batch_finding(self.app, finding.id, 'G06 project')
        self.db.session.expire_all()
        self.assertEqual(result, 'skipped')
        # AI-REASK-01-F1: the row stays, resolved with the pause's text, so the catch-up sweep retakes it later.
        rows = self.db.session.query(AIReview).filter_by(finding_id=finding.id, status_type='AUTO_TRIAGE').all()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0].verdict, rows[0].reasoning), ('failed', service.GATEWAY_PAUSE_REASON))
        self.assertEqual(self.db.session.query(AIReview).filter_by(finding_id=finding.id).count(), 1)


if __name__ == '__main__':
    unittest.main()
