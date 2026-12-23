"""INT-06 part G: the AI gateway as an AI review provider, the application side (plan: internal plan INT-06,
section 7; the contract is docs/ai-gateway-protocol.md).

What lives here: the settings that decide whether the gateway is used, the data notice an administrator accepts to turn
it on, the installation id behind the Idempotency-Key, what the application remembers of the gateway's usage numbers
(the pre-check), the circuit breaker, and what a refusal means for the cooldown. What does not: the HTTP
(`services/ai_gateway_client.py`) and the provider chain (`services/ai_review_service.py`), which calls in here.

Settings (all read through `SettingsService`, never from the licence file):

- `AI_GATEWAY_ENABLED`: off unless an administrator accepted the data notice (`enable`). The only writer is this
  module (`OWN_EDITOR` in `services/setting_key_policy.py`), because turning it on sends source code to a third party
  and the acceptance has to be recorded with the switch.
- `AI_GATEWAY_ACKNOWLEDGED_AT`, `AI_GATEWAY_NOTICE_VERSION`: when, and which version of the notice. A new notice
  version needs a new acceptance: until then the gateway is not used.
- `AI_GATEWAY_PRIORITY`: 40 by default, so a customer's own provider key (10, 20, 30) is tried first (K9). Set only
  by an administrator on the card (`set_priority`, audited; `OWN_EDITOR`), like the switch.
- The address and the key are not settings of the gateway: they are the intel feed's (`INTEL_FEED_URL`,
  `INTEL_FEED_LICENCE_KEY`; K2 a), so a key rotation reaches the gateway too and it works while the feed download is
  off.

Off means the application behaves exactly as before: `usable()` answers False after one setting read.
"""
import json
import logging
import threading
import uuid
from datetime import datetime, timedelta, timezone

from flask_babel import gettext, lazy_gettext

from services import ai_gateway_protocol as protocol
from services.ai_gateway_client import (LOCAL_BAD_ANSWER, LOCAL_REDIRECT, LOCAL_UNREACHABLE, AiGatewayClient,
                                        GatewayRefusal, GatewayUsage, is_usable_configuration)
from services.settings_service import parse_bool
from utils.errors import AdminInputError, N_

logger = logging.getLogger(__name__)

ENABLED_SETTING = 'AI_GATEWAY_ENABLED'
PRIORITY_SETTING = 'AI_GATEWAY_PRIORITY'
ACKNOWLEDGED_AT_SETTING = 'AI_GATEWAY_ACKNOWLEDGED_AT'
NOTICE_VERSION_SETTING = 'AI_GATEWAY_NOTICE_VERSION'
INSTALLATION_ID_SETTING = 'AI_GATEWAY_INSTALLATION_ID'
FEED_URL_SETTING = 'INTEL_FEED_URL'
FEED_KEY_SETTING = 'INTEL_FEED_LICENCE_KEY'

#: The provider name of the cooldown (`AI_REVIEW_QUOTA_COOLDOWN_UNTIL__AI_GATEWAY`) and of the provider chain.
PROVIDER = 'AI_GATEWAY'
CHAIN_NAME = 'gateway'
DEFAULT_PRIORITY = 40

#: The version of the data notice. Raise it when the notice's meaning changes (a field, a recipient, a retention):
#: every installation then has to accept it again before the gateway is used. Version 2 (review fix 5) names the
#: parser builder as the second flow that sends data, and the gateway's role as the fallback of your own provider.
NOTICE_VERSION = 2

#: Pauses (protocol section 5: "The application").
PAUSE_ONE_HOUR = timedelta(hours=1)
PAUSE_BREAKER = timedelta(minutes=10)
PAUSE_LIMIT_MAX = timedelta(days=35)
#: Failures in a row (no usable answer: unreachable, a 5xx, an answer that is not the protocol's) that open the breaker.
BREAKER_FAILURES = 3

MIRROR_KEY = 'ai_gateway:usage'
MIRROR_TTL_SECONDS = 60
BREAKER_KEY = 'ai_gateway:failures'
BREAKER_TTL_SECONDS = 3600

#: Refusals that stop the gateway for an hour: the answer will be the same until somebody changes something.
_ONE_HOUR_CODES = frozenset({'key_rejected', 'licence_inactive', 'right_missing', 'https_required', 'not_found',
                             'method_not_allowed', LOCAL_REDIRECT})
#: Refusals that count as "the gateway did not answer" for the breaker.
_FAILURE_CODES = frozenset({'unavailable', 'upstream_failed', LOCAL_UNREACHABLE, LOCAL_BAD_ANSWER})
#: Refusals that say the review itself, not the gateway, was the problem: nothing is paused and the breaker is left alone.
_NEUTRAL_CODES = frozenset({'rate_limited', 'too_large', 'bad_request'})
#: Refusals that pause every new review through the gateway (the review is not marked failed; it waits).
PAUSING_CODES = frozenset({'limit_reached', 'licence_inactive', 'fair_use_exceeded'})

_local = {'mirror': None, 'failures': 0, 'lock': threading.Lock()}


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

def _text(settings, key):
    try:
        return str(settings.get(key) or '').strip() if settings else ''
    except Exception:  # noqa: BLE001 -- an unreadable setting reads as unset
        return ''


def switched_on(settings) -> bool:
    """The switch alone (the installation's decision), without the acceptance or the configuration."""
    if not settings:
        return False
    return parse_bool(settings.get(ENABLED_SETTING), False, key=ENABLED_SETTING)


def acknowledged(settings) -> bool:
    """Whether the current version of the data notice was accepted: a time, and a version at or above this release's."""
    if not _text(settings, ACKNOWLEDGED_AT_SETTING):
        return False
    try:
        return int(_text(settings, NOTICE_VERSION_SETTING)) >= NOTICE_VERSION
    except ValueError:
        return False


def configuration(settings):
    """`(feed_url, licence_key)` when both are set in a form the client accepts, else None."""
    url, key = _text(settings, FEED_URL_SETTING), _text(settings, FEED_KEY_SETTING)
    return (url, key) if is_usable_configuration(url, key) else None


def host_of(settings) -> str:
    """The gateway's host[:port] (the feed's), for the cache key and the Connected features row; '' when none is set.
    Never the key."""
    from urllib.parse import urlsplit
    config = configuration(settings)
    return urlsplit(config[0]).netloc if config else ''


def priority(settings) -> int:
    """The gateway's place in the provider order: `AI_GATEWAY_PRIORITY`, 40 when empty; an unreadable value ranks last."""
    raw = _text(settings, PRIORITY_SETTING)
    if not raw:
        return DEFAULT_PRIORITY
    try:
        return int(raw)
    except ValueError:
        return 999


def configured(settings) -> bool:
    """Switched on, accepted and configured: the gateway may be asked, whatever its cooldown or limit say."""
    return switched_on(settings) and acknowledged(settings) and configuration(settings) is not None


def installation_id() -> str:
    """This installation's identity for the Idempotency-Key: a random lower-case UUID, made once and kept in
    `AI_GATEWAY_INSTALLATION_ID`. Not a secret; it names nothing about the customer. Two workers that both find none
    race on the insert and both read back the winner's value (`ON CONFLICT DO NOTHING`)."""
    from sqlalchemy import select, update
    from sqlalchemy.dialects.postgresql import insert
    from sqlalchemy.orm import Session

    from models import db
    from models.dashboard import SystemSetting

    with Session(db.engine) as session:
        def stored():
            value = session.execute(select(SystemSetting.value).where(SystemSetting.key == INSTALLATION_ID_SETTING)).scalar()
            try:
                return value if value and str(uuid.UUID(value)) == value else None
            except ValueError:
                return None

        current = stored()
        if current:
            return current
        session.execute(insert(SystemSetting).values(
            key=INSTALLATION_ID_SETTING, value=protocol.new_installation_id(),
            description='AI gateway: this installation\'s id for Idempotency-Key (not a secret)', is_secret=False,
        ).on_conflict_do_nothing(index_elements=['key']))
        session.commit()
        current = stored()
        if not current:
            # A row that is not a canonical UUID (edited by hand): replace it, but only the very value read, so two
            # workers doing this at once still end with one id.
            bad = session.execute(select(SystemSetting.value).where(SystemSetting.key == INSTALLATION_ID_SETTING)).scalar()
            session.execute(update(SystemSetting).where(SystemSetting.key == INSTALLATION_ID_SETTING,
                                                         SystemSetting.value == bad)
                            .values(value=protocol.new_installation_id()))
            session.commit()
            current = stored()
    if not current:
        raise RuntimeError('the installation id could not be stored')
    return current


def new_client(settings) -> AiGatewayClient:
    """A client for the configured address and key. Raises ValueError/FeedHttpError when there are none: callers ask
    `configured()` first."""
    config = configuration(settings)
    if config is None:
        raise ValueError('the AI gateway has no usable address or key')
    return AiGatewayClient(config[0], config[1], installation_id=installation_id())


# ---------------------------------------------------------------------------
# What the application remembers of the gateway's numbers (the pre-check, plan 7.4)
# ---------------------------------------------------------------------------

def _cache():
    from services.intel_feed_client import _cache as shared_cache
    return shared_cache()


def remember_usage(usage, *, now=None):
    """Keep the gateway's usage numbers for MIRROR_TTL_SECONDS in the shared cache (the process, without one). Only
    what the pre-check needs. The gateway's number always wins; this is never a count of ours."""
    if usage is None or usage.used is None:
        return
    now = now or datetime.now(timezone.utc)
    record = {'used': usage.used, 'limit': usage.limit, 'period': usage.period,
              'resets_at': usage.resets_at.isoformat() if usage.resets_at else None, 'at': now.timestamp()}
    cache = _cache()
    if cache is not None:
        try:
            cache.set(MIRROR_KEY, json.dumps(record), timeout=MIRROR_TTL_SECONDS)
            return
        except Exception:  # noqa: BLE001
            logger.warning('[AI-GATEWAY] could not cache the usage numbers', exc_info=True)
    with _local['lock']:
        _local['mirror'] = record


def last_usage(*, now=None) -> dict | None:
    """The remembered usage record (`used`, `limit`, `period`, `resets_at` as an aware datetime or None, `at`), or None
    when none is fresh."""
    now = now or datetime.now(timezone.utc)
    record = None
    cache = _cache()
    if cache is not None:
        try:
            raw = cache.get(MIRROR_KEY)
            record = json.loads(raw) if raw else None
        except Exception:  # noqa: BLE001
            record = None
    else:
        with _local['lock']:
            record = _local['mirror']
    if not isinstance(record, dict) or now.timestamp() - float(record.get('at') or 0) > MIRROR_TTL_SECONDS:
        return None
    resets = record.get('resets_at')
    try:
        record = dict(record, resets_at=datetime.fromisoformat(resets) if resets else None)
    except ValueError:
        return None
    return record


def limit_exhausted(*, now=None) -> bool:
    """Whether the remembered numbers say the licence's review limit is used up until a time in the future. False when
    nothing is remembered or the numbers do not say so: the gateway is then asked, and it decides (the application
    never refuses on its own count alone, plan 7.5)."""
    now = now or datetime.now(timezone.utc)
    record = last_usage(now=now)
    if not record or record.get('limit') is None or record.get('used') is None:
        return False
    return record['used'] >= record['limit'] and record['resets_at'] is not None and record['resets_at'] > now


# ---------------------------------------------------------------------------
# The circuit breaker and the cooldown a refusal asks for
# ---------------------------------------------------------------------------

def _count_failure() -> int:
    cache = _cache()
    if cache is not None:
        try:
            count = int(cache.get(BREAKER_KEY) or 0) + 1
            cache.set(BREAKER_KEY, count, timeout=BREAKER_TTL_SECONDS)
            return count
        except Exception:  # noqa: BLE001
            logger.warning('[AI-GATEWAY] could not count a failure in the cache', exc_info=True)
    with _local['lock']:
        _local['failures'] += 1
        return _local['failures']


def _clear_failures():
    cache = _cache()
    if cache is not None:
        try:
            cache.delete(BREAKER_KEY)
        except Exception:  # noqa: BLE001
            logger.warning('[AI-GATEWAY] could not clear the failure count', exc_info=True)
    with _local['lock']:
        _local['failures'] = 0


def reset_state():
    """Forget the remembered numbers and the failure count (the tests; "Test the connection" after a fix)."""
    _clear_failures()
    cache = _cache()
    if cache is not None:
        try:
            cache.delete(MIRROR_KEY)
        except Exception:  # noqa: BLE001
            pass
    with _local['lock']:
        _local['mirror'] = None


def first_limit_event(until) -> bool:
    """Whether this is the first time this installation sees the licence limit pause that ends at `until` (one UTC
    day is one event): the audit row `ai_gateway_limit_reached` is written once per pause, not per refused review.
    The shared cache decides atomically (`add`); without one, the caller's own check that no pause was in force is
    all there is."""
    cache = _cache()
    if cache is None:
        return True
    try:
        return bool(cache.add(f'ai_gateway:limit_event:{until.date().isoformat()}', 1, timeout=48 * 3600))
    except Exception:  # noqa: BLE001
        return True


def next_utc_midnight(now) -> datetime:
    return (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)


def pause_for(refusal, *, now=None):
    """`(until, reason)` for a refusal: the time the gateway is paused until and a short reason for the log, or
    `(None, None)` when the refusal only fails this review (a rate limit that outlasted its retry, a prompt the body
    limit does not take, a bad request, one failure of an unreachable gateway).

    - `limit_reached`: until `resets_at` (at most 35 days away); an answer without a usable time pauses for an hour.
    - `licence_inactive`: an hour; the licence is already inactive for the feed.
    - `fair_use_exceeded`: until the end of the UTC day (or the time the gateway names, at most 36 hours away).
    - a refused key, a missing right, a configuration fault: an hour.
    - three failures in a row (`BREAKER_FAILURES`): ten minutes, and the count starts again.
    """
    now = now or datetime.now(timezone.utc)
    code = refusal.code
    if code == 'limit_reached':
        until = refusal.resets_at
        if until is None or until <= now:
            return now + PAUSE_ONE_HOUR, 'limit_reached'
        return min(until, now + PAUSE_LIMIT_MAX), 'limit_reached'
    if code == 'fair_use_exceeded':
        until = refusal.resets_at
        if until is None or until <= now:
            until = next_utc_midnight(now)
        return min(until, now + timedelta(hours=36)), 'fair_use_exceeded'
    if code in _ONE_HOUR_CODES:
        return now + PAUSE_ONE_HOUR, code
    if code in _FAILURE_CODES:
        if _count_failure() >= BREAKER_FAILURES:
            _clear_failures()
            return now + PAUSE_BREAKER, 'unavailable_in_a_row'
        return None, None
    return None, None


def note_outcome(outcome, *, now=None):
    """Book what a request came back with and return the pause it asks for, `(until, reason)` or `(None, None)`.

    A good answer clears the failure count and remembers the usage headers. A refusal remembers the usage headers it
    carries (a `limit_reached` answer has them) and is turned into a pause by `pause_for`. Refusals that blame the
    review rather than the gateway (`_NEUTRAL_CODES`) change nothing.
    """
    now = now or datetime.now(timezone.utc)
    usage = getattr(outcome, 'usage', None)
    if usage is not None:
        remember_usage(usage, now=now)
    if isinstance(outcome, GatewayRefusal):
        if outcome.code in _NEUTRAL_CODES:
            return None, None
        return pause_for(outcome, now=now)
    _clear_failures()
    return None, None


# ---------------------------------------------------------------------------
# What a person is told
# ---------------------------------------------------------------------------

_SENTENCES = {
    'key_rejected': lazy_gettext('The gateway did not accept the licence key.'),
    'licence_inactive': lazy_gettext('The gateway says the licence is not active.'),
    'right_missing': lazy_gettext('The licence does not include AI review.'),
    'limit_reached': lazy_gettext('The AI review limit of the licence has been reached.'),
    'rate_limited': lazy_gettext('The gateway is busy. Try again in a moment.'),
    'fair_use_exceeded': lazy_gettext('The gateway\'s fair use ceiling for today has been reached.'),
    'unavailable': lazy_gettext('The gateway did not answer.'),
    'upstream_failed': lazy_gettext('The gateway did not answer.'),
    LOCAL_UNREACHABLE: lazy_gettext('The gateway did not answer.'),
    LOCAL_BAD_ANSWER: lazy_gettext('The gateway did not answer.'),
}
_OTHER_SENTENCE = lazy_gettext('The gateway refused the request.')


def refusal_sentence(refusal) -> str:
    """Our own sentence for a refusal, in the request's language. The gateway's text is never used (it is not kept)."""
    return str(_SENTENCES.get(refusal.code, _OTHER_SENTENCE))


def data_notice() -> dict:
    """The data notice an administrator accepts before the gateway is used (plan 8.5), versioned. Written from
    docs/ai-gateway-protocol.md sections 8 to 10; a change of what leaves the installation raises NOTICE_VERSION."""
    return {
        'version': NOTICE_VERSION,
        'title': lazy_gettext('Before you turn on the included AI service'),
        'paragraphs': (
            lazy_gettext('The included AI service sends two kinds of data to the subscription\'s gateway at your intel '
                         'feed address: each AI review, and the parser builder\'s sample report skeleton. The gateway '
                         'passes it to a language model provider and returns the answer. It is also used when your own '
                         'AI provider is unavailable or fails, as the last one asked by default. Nothing is sent '
                         'while the service is off.'),
            lazy_gettext('What is sent for a review: the finding\'s title, severity, CWE, file path and line, the name '
                         'of the scanner, the finding\'s description, the code excerpt read from your repository, the '
                         'commit and branch, and for a decision review the name of the person who decided and their '
                         'note. For a dependency finding it also sends the package, its version, the CVE and the '
                         'advisory evidence. Secrets are masked by patterns, which is not a guarantee.'),
            lazy_gettext('What is sent for the parser builder: when you ask the builder for an AI proposal, the '
                         'structure of the sample report you uploaded, with a few example values per key after '
                         'redaction rules have been applied. The file itself is never sent. Redaction is by '
                         'patterns, which is not a guarantee.'),
            lazy_gettext('How much: the code excerpt and the whole prompt are cut to the lengths set under Limits on '
                         'the AI Review tab. A prompt that does not fit the gateway\'s size limit is not sent.'),
            lazy_gettext('Who receives it: the gateway\'s operator, the model provider it routes to and that '
                         'provider\'s sub-processors, as listed in the data processing agreement of your '
                         'subscription. Only provider endpoints that keep no copy of a request are used.'),
            lazy_gettext('What is kept: the gateway stores no prompt and no answer. It keeps counts, times, the model '
                         'name and request ids for 30 days, and daily totals for 13 months.'),
            lazy_gettext('A Project, Environment or Product with AI review switched off sends nothing, with or '
                         'without this service.'),
        ),
        'acknowledgement': lazy_gettext('I have read this notice and I accept that AI reviews and parser builder '
                                        'samples are sent as described.'),
    }


# ---------------------------------------------------------------------------
# The administrator's switch
# ---------------------------------------------------------------------------

def _upsert(session, key, value):
    from models.dashboard import SystemSetting
    row = session.get(SystemSetting, key)
    if row is None:
        session.add(SystemSetting(key=key, value=str(value), is_secret=False))
    else:
        row.value = str(value)


def enable(user, settings, *, notice_version, session=None):
    """Turn the included AI service on: the administrator accepted `notice_version` of the data notice. Writes the
    switch, the time and the version together with the audit row `ai_gateway_enabled` (one commit). Raises
    AdminInputError when the accepted version is not the current one or the feed address and key are not set."""
    from models import db
    from utils.audit import commit_audited_transaction, human_actor

    session = session or db.session
    if notice_version != NOTICE_VERSION:
        raise AdminInputError(N_('The data notice was changed. Read it again before turning the service on.'))
    if configuration(settings) is None:
        raise AdminInputError(N_('Set the intel feed address and the licence key first: the included AI service '
                                 'uses them.'))
    from services import licence_service
    if not licence_service.allows(licence_service.RIGHT_AI_REVIEW):
        # The card hides the form without the right; a direct POST must not record an acceptance the gateway refuses.
        raise AdminInputError(N_('The included AI service becomes available with a licence.'))
    now = datetime.now(timezone.utc)
    _upsert(session, ENABLED_SETTING, '1')
    _upsert(session, ACKNOWLEDGED_AT_SETTING, now.isoformat())
    _upsert(session, NOTICE_VERSION_SETTING, NOTICE_VERSION)
    commit_audited_transaction(
        'ai_gateway_enabled', target_type='setting', target_id=ENABLED_SETTING,
        detail=f'Included AI service turned on; data notice version {NOTICE_VERSION} accepted for the gateway at {host_of(settings)}.',
        session=session, actor=human_actor(user))
    reset_state()


def disable(user, settings, *, session=None):
    """Turn the service off. The acceptance stays on record; turning it on again asks for it again only when the
    notice changed."""
    from models import db
    from utils.audit import commit_audited_transaction, human_actor

    session = session or db.session
    _upsert(session, ENABLED_SETTING, '0')
    commit_audited_transaction(
        'ai_gateway_disabled', target_type='setting', target_id=ENABLED_SETTING,
        detail='Included AI service turned off.', session=session, actor=human_actor(user))


#: The range a priority may take (the other providers' rows use small numbers too).
PRIORITY_MIN, PRIORITY_MAX = 1, 999


def set_priority(user, settings, raw, *, session=None) -> int:
    """The administrator's choice of the gateway's place in the provider order, audited (`ai_gateway_priority_changed`).
    Raises AdminInputError for anything that is not a whole number from 1 to 999."""
    from models import db
    from utils.audit import commit_audited_transaction, human_actor

    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        value = None
    if value is None or not PRIORITY_MIN <= value <= PRIORITY_MAX:
        raise AdminInputError(N_('The priority is a whole number from 1 to 999.'))
    session = session or db.session
    before = priority(settings)
    _upsert(session, PRIORITY_SETTING, str(value))
    commit_audited_transaction(
        'ai_gateway_priority_changed', target_type='setting', target_id=PRIORITY_SETTING,
        detail=f'Included AI service priority changed from {before} to {value}.', session=session,
        actor=human_actor(user))
    return value


def check_connection(settings) -> dict:
    """"Test the connection": one `GET /ai/v1/usage`, which counts as no review. `{'ok': bool, 'usage': GatewayUsage or
    None, 'refusal': GatewayRefusal or None, 'sentence': str}`. A good answer also refreshes the remembered numbers and
    clears the failure count; a refusal is not turned into a pause (it is the administrator looking, not a review)."""
    if configuration(settings) is None:
        return {'ok': False, 'usage': None, 'refusal': None,
                'sentence': gettext('Set the intel feed address and the licence key first.')}
    if not (switched_on(settings) and acknowledged(settings)):
        # Nothing is sent while the service is off or its current data notice is not accepted (review I1): the
        # card offers the test only in the `on` state, and a direct POST gets the same answer.
        return {'ok': False, 'usage': None, 'refusal': None,
                'sentence': gettext('Accept the data notice and turn the included AI service on first.')}
    with new_client(settings) as client:
        outcome = client.usage()
    if isinstance(outcome, GatewayRefusal):
        return {'ok': False, 'usage': None, 'refusal': outcome, 'sentence': refusal_sentence(outcome)}
    remember_usage(outcome)
    _clear_failures()
    if outcome.used is not None and (outcome.limit is None or outcome.used < outcome.limit):
        # The gateway says there is room (a higher limit was installed, the period turned): a pause written for an
        # earlier answer no longer holds, and the administrator just asked. The next refusal writes a new one.
        from services import ai_review_service
        ai_review_service._clear_quota_cooldown(ai_review_service.GATEWAY_COOLDOWN_PROVIDER)
    return {'ok': True, 'usage': outcome, 'refusal': None, 'sentence': ''}


def usage_view(usage: GatewayUsage | None) -> dict | None:
    """The numbers a page prints, from the remembered record or a `GatewayUsage`."""
    if usage is None:
        return None
    return {'used': usage.used, 'limit': usage.limit, 'period': usage.period,
            'resets_at': usage.resets_at.isoformat() if usage.resets_at else None}

