"""The AI gateway protocol, application side (INT-06 part A).

The contract is `docs/ai-gateway-protocol.md` (the same text sits in `secops-feed/docs/`; both repositories pin its digest).
This module holds what the application needs from it before there is a client (INT-06-G): the endpoint paths, the flows,
the status codes and error codes the gateway can answer with, and the one rule for the `Idempotency-Key` header. Nothing
here sends a request.

Why the idempotency rule is written down and tested: the gateway counts one review once however many times the same
review is sent (a timeout and a retry, a second provider attempt, a job queue retry). The key is what lets it tell a retry
from a new review, so two sends of the same review must produce the same key, and two different reviews must not.
"""
import hashlib
import re
import uuid

PROTOCOL_VERSION = '1'
PATH_PREFIX = '/ai/v1'
CHAT_PATH = PATH_PREFIX + '/chat/completions'
USAGE_PATH = PATH_PREFIX + '/usage'

#: The SHA-256 of `docs/ai-gateway-protocol.md`. The gateway's test pins the same digest for its copy, so the two copies are
#: held equal without either repository reading the other; a change to the document updates both pins.
PROTOCOL_DOC_SHA256 = '7f668b1e1d609285bb775873e29cf71bc1b20e715fe05f89e6f7bfe22dd8356f'

#: The `X-Secops-Flow` values. `review` and `triage` count as one AI review each; `parser_builder` does not count.
FLOWS = ('review', 'triage', 'parser_builder')
COUNTED_FLOWS = ('review', 'triage')
RAW_COMPLETION_FLOW = 'parser_builder'

#: The application's own flow names (`ai_review_service`) and the gateway flow each is sent as. A new application flow has
#: to be placed here (`tests/test_int_06_protocol.py` reads the contract builder and fails otherwise): which model serves it
#: and whether it counts are decisions, not defaults.
GATEWAY_FLOW_OF_APP_FLOW = {
    'AUTO_TRIAGE': 'triage',
    'false_p': 'review',
    'risk_accepted': 'review',
    'risk_accepted_precheck': 'review',
}

#: Every error code the gateway answers with and its HTTP status (docs/ai-gateway-protocol.md, "Errors"). The Worker's own
#: table (`secops-feed/gateway/src/errors.ts`) is held equal to this one by a test on each side against the document.
ERROR_STATUS = {
    'key_rejected': 401,
    'licence_inactive': 402,
    'right_missing': 403,
    'https_required': 403,
    'not_found': 404,
    'method_not_allowed': 405,
    'too_large': 413,
    'bad_request': 422,
    'limit_reached': 429,
    'rate_limited': 429,
    'fair_use_exceeded': 429,
    'upstream_failed': 502,
    'unavailable': 503,
}

#: The request body limit, bytes. A prompt larger than this is not sent (the client fails the review, never cuts it).
MAX_BODY_BYTES = 512 * 1024

IDEMPOTENCY_PREFIX = 'sgi1_'
#: The form the gateway accepts: 16 to 128 characters of this set. The key this module makes is 69 long. `\Z`, not `$`: in
#: Python `$` also matches before a final line feed, and the set has none (the Worker's JavaScript `$` is strict).
IDEMPOTENCY_KEY_FORM = re.compile(r'^[A-Za-z0-9._:~-]{16,128}\Z')
_SUBJECT = re.compile(r'^[A-Za-z0-9._:-]{1,64}\Z')


def new_installation_id() -> str:
    """A fresh installation identity: a random UUID, written once and kept (INT-06-G stores it). It is not a secret, and
    it names nothing about the customer; it only keeps this installation's keys apart from another one's."""
    return str(uuid.uuid4())


def idempotency_key(installation_id: str, flow: str, subject: str, prompt: str) -> str:
    """The `Idempotency-Key` of one review.

        sgi1_ + hex(SHA-256(<canonical>))

    where `<canonical>` is these five lines joined with a line feed, UTF-8, no trailing line feed:

        sgi1
        <installation_id>      lower case UUID, as written by `new_installation_id`
        <flow>                 `review`, `triage` or `parser_builder`
        <subject>              what is being reviewed, chosen by the caller: `finding:<finding id>` for a review or a
                               triage, `parser_builder:<draft id>` (or `parser_builder:adhoc`) for the parser builder
        <prompt digest>        hex SHA-256 of the prompt text, UTF-8

    The prompt digest is in the key on purpose: a changed prompt (an analyst edited the note, the source moved) is a new
    review, and counts as one. The same finding sent twice with the same prompt (a retry, the next provider attempt, the
    job queue) is one. The key carries nothing readable: not the finding id, not the prompt.
    """
    try:
        installation = str(uuid.UUID(installation_id))
    except (ValueError, AttributeError, TypeError):
        raise ValueError('installation_id must be a UUID') from None
    if installation != str(installation_id):
        raise ValueError('installation_id must be a lower case UUID in canonical form')
    if flow not in FLOWS:
        raise ValueError(f'flow must be one of {", ".join(FLOWS)}')
    if not isinstance(subject, str) or not _SUBJECT.match(subject):
        raise ValueError('subject must be 1 to 64 characters of letters, digits and . _ : -')
    if not isinstance(prompt, str) or not prompt:
        raise ValueError('prompt must be a non-empty string')
    digest = hashlib.sha256(prompt.encode('utf-8')).hexdigest()
    canonical = '\n'.join(('sgi1', installation, flow, subject, digest))
    return IDEMPOTENCY_PREFIX + hashlib.sha256(canonical.encode('utf-8')).hexdigest()
