"""INTG-09 part D: `POST /integrations/webhooks/<public_id>` -- a provider's webhook delivery (plan §3.6).

No login, no session, no CSRF (exempted by view name in app.py); the delivery is authorized by its signature, or
Azure DevOps' basic credential, against the connection's own secret. The request only verifies and queues: no call to
any tracker is made before the answer, which is a small JSON `{"status": ...}` and nothing else (SEC-10: no provider
sentence, no detail of why). The minute job `webhook_dispatch` does the reading.

In order (plan §3.6): (1) the installation switch off -> 404; (2) an unknown, disabled or switched-off hook -> the same
404; (3) a body over WEBHOOK_MAX_BYTES -> 413, before parsing; (4) the signature -> 401 (a counter and a log line, no
row); (5) the delivery id and the event; an event that is not read -> 202 `ignored`; (6) the hint queued -> 202
`queued`, or 200 `duplicate` when the delivery id was seen (the outbox's uniqueness is the replay protection, D8).

The log carries the provider, the event, the delivery id, the shortened public id and the outcome; never the body,
the headers, the secret or the signing token.
"""
import json
import logging

from flask import Blueprint, jsonify, request

from services.rate_limiter import limiter

logger = logging.getLogger(__name__)

integration_webhooks_bp = Blueprint('integration_webhooks', __name__, url_prefix='/integrations/webhooks')


def _hook_key():
    """The second limit's key: the hook itself, so one hook cannot be flooded from many addresses."""
    return 'hook:' + str((request.view_args or {}).get('public_id') or '')


def _answer(status, code):
    response = jsonify({'status': status})
    response.status_code = code
    return response


def _not_found():
    return _answer('not_found', 404)


@integration_webhooks_bp.route('/<public_id>', methods=['POST'])
@limiter.limit(lambda: _webhook_limit())
@limiter.limit(lambda: _webhook_limit(), key_func=_hook_key)
def receive(public_id):
    from services.integrations import connections
    from services.integrations.webhooks import parse, verify
    from services.integrations.webhooks import service as webhooks

    if not webhooks.inbound_enabled():
        return _not_found()
    connection = webhooks.connection_for(public_id)
    if connection is None or not webhooks.accepts(connection):
        return _not_found()
    tag = f'{connection.provider} hook {webhooks.short_id(public_id)}'

    # The body cap, before anything is parsed: the declared length first, then the bytes themselves (a chunked body
    # declares none). Werkzeug's own cap is set too, so form parsing could never read past it either.
    request.max_content_length = webhooks.WEBHOOK_MAX_BYTES
    declared = request.content_length
    if declared is not None and declared > webhooks.WEBHOOK_MAX_BYTES:
        webhooks.record_rejection(connection, 'too_large')
        logger.info("Inbound webhook: %s refused: body over %s bytes (declared).", tag, webhooks.WEBHOOK_MAX_BYTES)
        return _answer('too_large', 413)
    body = request.get_data(cache=False) or b''
    if len(body) > webhooks.WEBHOOK_MAX_BYTES:
        webhooks.record_rejection(connection, 'too_large')
        logger.info("Inbound webhook: %s refused: body over %s bytes.", tag, webhooks.WEBHOOK_MAX_BYTES)
        return _answer('too_large', 413)

    secret = connections.webhook_secret_of(connection)
    # GitLab's signing token, when the administrator pasted one: a delivery with `webhook-signature` is checked
    # against it alone (D10); `X-Gitlab-Token` is checked against our secret.
    signing_token = connections.webhook_signing_token_of(connection) if connection.provider == 'gitlab' else None
    verdict = verify.verify(connection.provider, secret, request.headers, body, signing_token=signing_token)
    if not verdict:
        webhooks.record_rejection(connection, verdict.reason)
        logger.info("Inbound webhook: %s refused: %s.", tag, verdict.reason)
        return _answer('rejected', 401)

    try:
        doc = json.loads(body.decode('utf-8')) if body.strip() else {}
    except (UnicodeDecodeError, ValueError, RecursionError):
        # RecursionError: a signed body of a hundred thousand `[` is valid text but not parseable JSON.
        webhooks.record_rejection(connection, 'malformed_body')
        logger.info("Inbound webhook: %s refused: the body is not JSON.", tag)
        return _answer('malformed', 400)
    if not isinstance(doc, dict):
        doc = {}

    delivery_id = parse.delivery_id(connection.provider, request.headers, body, doc)
    kind, event_name, hint = parse.classify(connection.provider, request.headers, doc)
    if kind == parse.KIND_PUSH and not connection.webhook_scan_trigger:
        kind = None
    if kind is None:
        webhooks.record_delivery(connection, event_name, webhooks.OUTCOME_IGNORED,
                                 f'{event_name or "event"}: not read')
        logger.info("Inbound webhook: %s delivery %s (%s) ignored: not an event that is read.", tag, delivery_id,
                    event_name or '-')
        return _answer('ignored', 202)

    event_type = webhooks.EVENT_ISSUE if kind == parse.KIND_ISSUE else webhooks.EVENT_PUSH
    outcome = webhooks.enqueue_hint(connection, event_type, delivery_id, {'event': event_name, **hint})
    if outcome == 'duplicate':
        logger.info("Inbound webhook: %s delivery %s (%s) seen before; duplicate.", tag, delivery_id, event_name)
        return _answer('duplicate', 200)
    webhooks.record_delivery(connection, event_name, webhooks.OUTCOME_QUEUED, f'{event_name}: queued')
    logger.info("Inbound webhook: %s delivery %s (%s) queued.", tag, delivery_id, event_name)
    return _answer('queued', 202)


def _webhook_limit():
    from services.integrations.webhooks.service import WEBHOOK_LIMIT
    return WEBHOOK_LIMIT
