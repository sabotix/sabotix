"""INT-06 part G: the AI gateway client (`services/ai_gateway_client.py`) against a local fake gateway.

No database and no real address: the fake (`tests/ai_gateway_fake.py`) listens on 127.0.0.1. What is pinned: the request
(bearer, flow, Idempotency-Key from the protocol's test vector, the body), every answer of the protocol turned into a
`GatewayReply` or a `GatewayRefusal`, no redirect followed, nothing of the key, the prompt or the answer in a log line,
https only (http to this machine), and the single `requests.Session(` site the Connected features row names.
"""
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import ai_gateway_protocol as protocol  # noqa: E402
from services.ai_gateway_client import (AiGatewayClient, GatewayRefusal, GatewayReply, GatewayUsage,  # noqa: E402
                                        gateway_base_url, is_usable_configuration)
from services.intel_feed_client import FeedHttpError  # noqa: E402
from tests.ai_gateway_fake import INSTALLATION_ID, KEY, Answer, FakeGateway, completion, error  # noqa: E402

PROMPT = 'Review this finding.\n'
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def gateway():
    with FakeGateway() as fake:
        yield fake


def client_for(fake, **kwargs):
    kwargs.setdefault('sleep', lambda seconds: None)
    return AiGatewayClient(fake.url, KEY, installation_id=INSTALLATION_ID, version='9.9.9', **kwargs)


def chat(fake, prompt=PROMPT, **kwargs):
    with client_for(fake) as client:
        return client.chat(prompt, flow=kwargs.pop('flow', 'review'), subject=kwargs.pop('subject', 'finding:4242'),
                           **kwargs)


# -- the request ---------------------------------------------------------------------------------------------------

def test_the_request_is_the_protocols(gateway):
    reply = chat(gateway, max_tokens=6000)
    assert isinstance(reply, GatewayReply)
    (seen,) = gateway.seen
    assert seen.method == 'POST' and seen.path == '/ai/v1/chat/completions'
    assert seen.headers['authorization'] == f'Bearer {KEY}'
    assert seen.headers['content-type'] == 'application/json'
    assert seen.headers['x-secops-flow'] == 'review'
    # the documented test vector: installation 00000000-0000-4000-8000-000000000001, review, finding:4242, this prompt
    assert seen.headers['idempotency-key'] == 'sgi1_7d15fe7b74f7a28db515cebc5412fd5b8c72132413fdf768680c75cda6343981'
    assert protocol.IDEMPOTENCY_KEY_FORM.match(seen.headers['idempotency-key'])
    assert seen.json() == {'messages': [{'role': 'user', 'content': PROMPT}], 'max_tokens': 6000}
    assert seen.headers['user-agent'].startswith('secops-center/9.9.9 ')


def test_no_max_tokens_is_not_sent(gateway):
    chat(gateway)
    assert gateway.seen[0].json() == {'messages': [{'role': 'user', 'content': PROMPT}]}


def test_the_triage_flow_and_another_subject_make_another_key(gateway):
    chat(gateway, flow='triage')
    chat(gateway, subject='finding:4243')
    keys = {s.headers['idempotency-key'] for s in gateway.seen}
    assert keys == {'sgi1_c7563f6c8d218cdd061ba08c950537286283a36b68f76dcba2e755fc69aaedba',
                    'sgi1_f342744981eb70fb2bb5aa60d6e66f2b0b756cbf7092c74b48dbc0355bce4662'}
    assert gateway.seen[0].headers['x-secops-flow'] == 'triage'


def test_a_prompt_over_the_body_limit_is_not_sent(gateway):
    refusal = chat(gateway, 'x' * protocol.MAX_BODY_BYTES)
    assert isinstance(refusal, GatewayRefusal)
    assert (refusal.code, refusal.sent) == ('too_large', False)
    assert gateway.seen == []


# -- a good answer ---------------------------------------------------------------------------------------------------

def test_a_good_answer_is_read(gateway):
    gateway.script(completion('hello', model='example-vendor/model-a', total_tokens=77))
    reply = chat(gateway)
    assert isinstance(reply, GatewayReply)
    assert (reply.content, reply.finish_reason, reply.total_tokens) == ('hello', 'stop', 77)
    assert reply.model == 'example-vendor/model-a'
    assert reply.request_id == 'gw_0123456789ab'
    assert reply.usage == GatewayUsage(used=5, limit=100, period='month',
                                       resets_at=datetime(2099, 1, 1, tzinfo=timezone.utc))


def test_a_licence_without_a_limit_has_no_limit_or_reset(gateway):
    answer = completion('ok')
    answer.headers = {'X-Secops-AI-Used': '9'}
    gateway.script(answer)
    usage = chat(gateway).usage
    assert (usage.used, usage.limit, usage.resets_at) == (9, None, None)


@pytest.mark.parametrize('answer', [
    Answer(200, raw=b'not json'),
    Answer(200, {'choices': []}),
    Answer(200, {'choices': [{'message': {'content': '   '}}]}),
    Answer(200, {'choices': [{'message': {'content': 5}}]}),
    Answer(200, ['a list']),
])
def test_a_200_that_is_not_a_completion_is_a_bad_answer(gateway, answer):
    gateway.script(answer)
    refusal = chat(gateway)
    assert isinstance(refusal, GatewayRefusal) and refusal.code == 'bad_answer' and refusal.reference


def test_an_oversized_answer_is_not_read(gateway):
    gateway.script(Answer(200, raw=b'{"a": "' + b'x' * (3 * 1024 * 1024) + b'"}'))
    assert chat(gateway).code == 'bad_answer'


def test_an_odd_model_name_is_dropped_not_trusted(gateway):
    gateway.script(completion('ok', model='bad model\nname'))
    assert chat(gateway).model is None


# -- the protocol's errors -------------------------------------------------------------------------------------------

@pytest.mark.parametrize('answer,code,status', [
    (error(401, 'key_rejected'), 'key_rejected', 401),
    (error(402, 'licence_inactive', reason='unpaid'), 'licence_inactive', 402),
    (error(403, 'right_missing'), 'right_missing', 403),
    (error(403, 'https_required'), 'https_required', 403),
    (error(413, 'too_large'), 'too_large', 413),
    (error(422, 'bad_request'), 'bad_request', 422),
    (error(502, 'upstream_failed'), 'upstream_failed', 502),
    (error(503, 'unavailable'), 'unavailable', 503),
    (error(429, 'fair_use_exceeded', resets_at='2099-01-02T00:00:00Z'), 'fair_use_exceeded', 429),
])
def test_each_error_code_is_returned_not_raised(gateway, answer, code, status):
    gateway.script(answer)
    refusal = chat(gateway)
    assert isinstance(refusal, GatewayRefusal)
    assert (refusal.code, refusal.status) == (code, status)
    assert refusal.sent is True and refusal.request_id == 'gw_0123456789ab'


def test_a_licence_inactive_reason_is_kept_when_it_is_known(gateway):
    gateway.script(error(402, 'licence_inactive', reason='unpaid'), error(402, 'licence_inactive', reason='a secret'))
    assert chat(gateway).reason == 'unpaid'
    assert chat(gateway).reason is None


def test_a_limit_reached_carries_its_reset_and_usage(gateway):
    gateway.script(error(429, 'limit_reached', resets_at='2099-02-01T00:00:00Z',
                         headers={'X-Secops-AI-Used': '100', 'X-Secops-AI-Limit': '100', 'X-Secops-AI-Period': 'licence',
                                  'X-Secops-AI-Resets-At': '2099-02-01T00:00:00Z'}))
    refusal = chat(gateway)
    assert refusal.code == 'limit_reached'
    assert refusal.resets_at == datetime(2099, 2, 1, tzinfo=timezone.utc)
    assert (refusal.usage.used, refusal.usage.limit, refusal.usage.period) == (100, 100, 'licence')


def test_a_rate_limit_is_waited_for_once_with_the_same_key(gateway):
    waits = []
    gateway.script(error(429, 'rate_limited', headers={'Retry-After': '3'}), completion('after the wait'))
    with AiGatewayClient(gateway.url, KEY, installation_id=INSTALLATION_ID, sleep=waits.append) as client:
        reply = client.chat(PROMPT, flow='review', subject='finding:4242')
    assert isinstance(reply, GatewayReply) and reply.content == 'after the wait'
    assert waits == [3]
    first, second = gateway.seen
    assert first.headers['idempotency-key'] == second.headers['idempotency-key']


def test_a_second_rate_limit_is_returned(gateway):
    gateway.script(error(429, 'rate_limited'), error(429, 'rate_limited'))
    refusal = chat(gateway)
    assert refusal.code == 'rate_limited' and len(gateway.seen) == 2


def test_the_wait_is_capped(gateway):
    waits = []
    gateway.script(error(429, 'rate_limited', headers={'Retry-After': '3600'}), completion())
    with AiGatewayClient(gateway.url, KEY, installation_id=INSTALLATION_ID, sleep=waits.append) as client:
        client.chat(PROMPT, flow='review', subject='finding:4242')
    assert waits and waits[0] <= 20


@pytest.mark.parametrize('answer,code', [
    (Answer(500, raw=b'<html>boom</html>'), 'unavailable'),
    (Answer(402, raw=b''), 'licence_inactive'),
    (Answer(401, {'something': 'else'}), 'key_rejected'),
    (Answer(502, raw=b'x'), 'upstream_failed'),
    (Answer(418, raw=b'x'), 'bad_answer'),
])
def test_an_answer_without_the_envelope_is_named_from_its_status(gateway, answer, code):
    gateway.script(answer)
    assert chat(gateway).code == code


def test_an_unknown_error_code_falls_back_to_the_status(gateway):
    gateway.script(Answer(402, {'error': {'code': 'something_new'}}))
    assert chat(gateway).code == 'licence_inactive'


def test_the_wrong_key_is_a_key_rejected(gateway):
    with AiGatewayClient(gateway.url, 'sfk_wrongxxxxxxxx', installation_id=INSTALLATION_ID) as client:
        refusal = client.chat(PROMPT, flow='review', subject='finding:4242')
    assert refusal.code == 'key_rejected'


# -- redirects, the network ----------------------------------------------------------------------------------------

def test_a_redirect_is_not_followed():
    with FakeGateway() as other, FakeGateway() as first:
        first.script(Answer(302, headers={'Location': other.url + 'ai/v1/chat/completions'}))
        refusal = chat(first)
        assert (refusal.code, refusal.status) == ('redirect', 302)
        assert other.seen == []


def test_an_unreachable_gateway_is_a_refusal_with_a_reference():
    with FakeGateway() as fake:
        url = fake.url
    with AiGatewayClient(url, KEY, installation_id=INSTALLATION_ID) as client:
        refusal = client.chat(PROMPT, flow='review', subject='finding:4242')
    assert isinstance(refusal, GatewayRefusal)
    assert (refusal.code, refusal.status) == ('unreachable', 0)
    assert re.fullmatch(r'[0-9a-f]{12}', refusal.reference)


def test_usage_is_read_and_is_not_a_review(gateway):
    with client_for(gateway) as client:
        usage = client.usage()
    assert usage == GatewayUsage(used=5, limit=100, period='month',
                                 resets_at=datetime(2099, 1, 1, tzinfo=timezone.utc), state='active', tokens_month=1234)
    (seen,) = gateway.seen
    assert (seen.method, seen.path) == ('GET', '/ai/v1/usage')
    assert 'idempotency-key' not in seen.headers and 'x-secops-flow' not in seen.headers


def test_usage_refused_is_a_refusal(gateway):
    gateway.script(error(402, 'licence_inactive'))
    with client_for(gateway) as client:
        assert client.usage().code == 'licence_inactive'


# -- nothing sensitive in a log line --------------------------------------------------------------------------------

def test_no_key_prompt_or_answer_is_logged(gateway, caplog):
    secret_prompt = 'SECRET-PROMPT-TEXT-0001'
    secret_answer = 'SECRET-ANSWER-TEXT-0002'
    gateway.script(completion(secret_answer), error(503, 'unavailable'), Answer(200, raw=b'not json'))
    with caplog.at_level(logging.DEBUG):
        chat(gateway, secret_prompt)
        chat(gateway, secret_prompt)
        chat(gateway, secret_prompt)
        with FakeGateway() as gone:
            url = gone.url
        with AiGatewayClient(url, KEY, installation_id=INSTALLATION_ID) as client:
            client.chat(secret_prompt, flow='review', subject='finding:1')
    text = '\n'.join(record.getMessage() for record in caplog.records)
    for secret in (KEY, secret_prompt, secret_answer, 'text that must never be kept'):
        assert secret not in text
    assert 'AI-GATEWAY' in text


def test_the_client_does_not_show_the_key():
    client = AiGatewayClient('https://feed.example.com/feed/v1/', KEY, installation_id=INSTALLATION_ID)
    assert KEY not in repr(client.__dict__) and KEY not in repr(client._session.auth)


# -- the address and the key ------------------------------------------------------------------------------------------

def test_the_gateway_is_on_the_feeds_host():
    assert gateway_base_url('https://feed.example.com/feed/v1/') == 'https://feed.example.com/ai/v1/'
    assert gateway_base_url('https://feed.example.com:8443') == 'https://feed.example.com:8443/ai/v1/'
    assert gateway_base_url('http://127.0.0.1:9/feed/') == 'http://127.0.0.1:9/ai/v1/'


@pytest.mark.parametrize('address', ['http://feed.example.com/feed/', 'ftp://feed.example.com/', '', None,
                                     'https://user:pass@feed.example.com/', 'https://feed.example.com/?q=1'])
def test_an_address_the_feed_client_refuses_is_refused(address):
    with pytest.raises(FeedHttpError):
        gateway_base_url(address)
    assert is_usable_configuration(address, KEY) is False


def test_a_key_that_is_not_a_bearer_token_is_refused():
    assert is_usable_configuration('https://feed.example.com/', 'has a space') is False
    assert is_usable_configuration('https://feed.example.com/', '') is False
    assert is_usable_configuration('https://feed.example.com/', KEY) is True
    with pytest.raises(ValueError):
        AiGatewayClient('https://feed.example.com/', 'has a space', installation_id=INSTALLATION_ID)


def test_the_client_has_one_session_and_one_construction_site():
    source = (ROOT / 'services' / 'ai_gateway_client.py').read_text(encoding='utf-8')
    assert source.count('requests.Session(') == 1
    assert 'def _new_session' in source
    for forbidden in ('requests.get(', 'requests.post(', 'requests.request(', 'urlopen('):
        assert forbidden not in source
    # TLS verification is never switched off
    assert 'verify=False' not in source and 'session.verify = True' in source
