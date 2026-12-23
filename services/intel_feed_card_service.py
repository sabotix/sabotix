"""INT-03 part 7: what the Intel feed card says about the licence and the download, and the readiness sentence.

The facts come from elsewhere: `licence_service.licence_status()` (the installed licence and its standing),
`intel_feed_client.feed_client_status()` (the download runs), `download_on()` and `feed_enabled()` (the switch; the
switch with an address and a key). This module turns them into what a person reads, and nothing else is decided here.

Rules (plan, section 11):

- One fixed sentence per run `reason` (`REASON_TEXTS`, held to `intel_feed_client.REASONS` by a test). A sentence never
  carries the stored error text: the card shows what this module writes, and only values it has checked (an exception's
  class name, a 12-digit reference, an HTTP status, one of the four 402 reason codes). The licence key is read for
  whether it is set and for nothing else, and a 402's free text never gets past the client (`VERDICT_REASONS`); the
  stored verdict is read again here by known code only.
- No clock time is written in a translatable text: "next check" takes the time from the timetable
  (`services.schedule.clock`) and passes it in.
- Text that has a value in it is built with `gettext` where it is shown and never cached, and a lazy string holds a
  constant (docs/i18n.md). What this module returns is plain `str` and raw values (datetimes), which Jinja escapes.
- A part that cannot be read is reported as `unreadable` and never takes the page down.

`build()` is the card's part; `stalled_note()` is the scan readiness page's (`scan_readiness_service`): it adds a
sentence to the OSV-Scanner database row and changes nothing else about it.
"""
import logging
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from flask_babel import format_decimal, gettext, lazy_gettext

from services import intel_feed_client as client
from services import licence_service as licence

logger = logging.getLogger(__name__)

#: The scheduled run is the first step of this timetable job (services/schedule.py); "next check" is its time.
CHAIN_JOB = 'intel_chain_job'


def _running_limit():
    """How long a check may run: Job Health's limit for the download's runs (two hours; a run asks for nothing new
    after 100 minutes). A row still `running` after that belongs to a process that died; the next check closes it."""
    from services.job_health_service import DEFAULT_MAX_RUNTIME_SECONDS, JOB_MAX_RUNTIME_SECONDS
    return timedelta(seconds=JOB_MAX_RUNTIME_SECONDS.get(client.FETCH_JOB_NAME, DEFAULT_MAX_RUNTIME_SECONDS))

# ---------------------------------------------------------------------------
# One sentence per reason
# ---------------------------------------------------------------------------

#: What a run's `reason` (`intel_feed_client.REASONS`) says, for the card's last check and recent checks. Each is one
#: fixed sentence; `reason_text` adds the checked value to three of them (an exception class and a reference, a
#: reference, an HTTP status) and the feed service's reason to `payment_required`.
REASON_TEXTS = {
    client.NOT_CONFIGURED: lazy_gettext('The feed service address or the licence key is missing or unusable (the '
                                        'address must be an https address). Check Download settings.'),
    client.INSECURE_URL: lazy_gettext('The feed service address does not use https, so nothing is downloaded from '
                                      'it.'),
    client.NO_FEED_KEY: lazy_gettext('This version of the application has no feed signing key, so it cannot verify a '
                                     'package. Update the application.'),
    client.LICENCE_MISSING: lazy_gettext('This installation requires a licence, and none is installed.'),
    client.LICENCE_INVALID: lazy_gettext('The installed licence no longer verifies; the Licence section says why.'),
    client.LICENCE_EXPIRED: lazy_gettext('The installed licence has expired, and no renewed one was available.'),
    client.LICENCE_NOT_YET_VALID: lazy_gettext('The installed licence is not valid yet.'),
    client.NO_RIGHT: lazy_gettext('The installed licence does not include the intel feed.'),
    client.PAYMENT_REQUIRED: lazy_gettext('The feed service reports the licence as not active.'),
    client.KEY_REJECTED: lazy_gettext('The feed service did not accept the licence key. Check the key in Download '
                                      'settings.'),
    client.REFUSED: lazy_gettext('The feed service, or a firewall or proxy in front of it, refused the request (HTTP '
                                 '403); this is not a licence state.'),
    client.NOT_FOUND: lazy_gettext('The feed service has no package at this address. Check the feed service '
                                   'address.'),
    client.SNAPSHOT_MISSING: lazy_gettext('The feed service no longer serves the snapshot that the newest delta '
                                          'builds on; the next snapshot replaces it.'),
    client.HTTP_ERROR: lazy_gettext('The feed service answered with an unexpected HTTP status.'),
    client.NETWORK: lazy_gettext('The feed service could not be reached.'),
    client.TOO_LARGE: lazy_gettext('A file from the feed service was larger than its limit, so it was not read.'),
    client.REJECTED: lazy_gettext('A package was refused; Last failed attempt says why.'),
    client.DEADLINE: lazy_gettext('The download ran out of time before it finished; the next check picks up what is '
                                  'missing.'),
    client.BUSY: lazy_gettext('Another check, or a package being applied, was running, so this check did not '
                              'start.'),
    client.UNEXPECTED: lazy_gettext('The check failed unexpectedly; the application log has the details.'),
    client.INTERRUPTED: lazy_gettext('The application stopped while this check was running, for example for a '
                                     'restart.'),
    client.NOTHING_APPLIED: lazy_gettext('A package was downloaded, but none of its sections could be applied; the '
                                         'section table says why.'),
}
#: A reason this version does not know (a row a newer version wrote): said without echoing the stored code.
_UNKNOWN_REASON = lazy_gettext('The check ended for a reason this version does not recognise.')

#: The feed service's 402 reasons (docs/intel-feed-format.md, section 13), as a person reads them. The body's own words
#: are never shown: only a known code gets past the client.
SERVICE_REASON_TEXTS = {
    'unpaid': lazy_gettext('The feed service reports the licence as unpaid.'),
    'expired': lazy_gettext('The feed service reports the licence as expired.'),
    'suspended': lazy_gettext('The feed service reports the licence as suspended.'),
    'revoked': lazy_gettext('The feed service reports the licence as revoked.'),
}

#: What a stored error carries that this module may show: an exception's class name or an HTTP status, and the
#: reference the log holds the detail under. Anything else in it is not read.
_PROBLEM = re.compile(r'^(?:[A-Za-z_][A-Za-z0-9_]{0,79}|HTTP [1-5][0-9]{2})$')
_REFERENCE = re.compile(r'^[0-9a-f]{12}$')


def _stored_value(run, name, pattern):
    """A value of the run's stored error (`error_i18n['params']`) when it has the expected form, else None."""
    i18n = run.get('error_i18n')
    params = i18n.get('params') if isinstance(i18n, dict) else None
    value = params.get(name) if isinstance(params, dict) else None
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def _verdict_reason(run):
    """The 402 reason code a run recorded, if it is one of the four known ones."""
    verdict = run.get('service_verdict')
    reason = verdict.get('reason') if isinstance(verdict, dict) else None
    return reason if isinstance(reason, str) and reason in SERVICE_REASON_TEXTS else None


def reason_text(run):
    """The sentence for a run's reason, in the request's language, or None when it has none (it worked).

    `run` is a run of `feed_client_status()`. Never the stored error text: a fixed sentence, with at most an exception's
    class, a reference and an HTTP status that passed a check, and for `payment_required` the feed service's own reason
    when it is one of the known codes.
    """
    reason = run.get('reason')
    if not reason:
        return None
    if reason not in REASON_TEXTS:
        return str(_UNKNOWN_REASON)
    if reason == client.NETWORK:
        problem, reference = _stored_value(run, 'problem', _PROBLEM), _stored_value(run, 'reference', _REFERENCE)
        if problem and reference:
            return gettext('The feed service could not be reached (%(problem)s, reference %(reference)s).',
                           problem=problem, reference=reference)
    elif reason == client.UNEXPECTED:
        reference = _stored_value(run, 'reference', _REFERENCE)
        if reference:
            return gettext('The check failed unexpectedly (reference %(reference)s); the application log has the '
                           'details.', reference=reference)
    elif reason == client.HTTP_ERROR:
        status = run.get('http_status')
        if isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599:
            return gettext('The feed service answered with an unexpected HTTP status (%(status)s).', status=status)
    elif reason == client.PAYMENT_REQUIRED:
        code = _verdict_reason(run)
        if code:
            return str(SERVICE_REASON_TEXTS[code])
    return str(REASON_TEXTS[reason])


# ---------------------------------------------------------------------------
# The licence
# ---------------------------------------------------------------------------

#: The rights this release knows (`licence_service.RIGHTS`), as a person reads them.
RIGHT_LABELS = {
    licence.RIGHT_INTEL_FEED: lazy_gettext('Intel feed'),
    licence.RIGHT_AI_REVIEW: lazy_gettext('AI review'),
}

#: The states whose licence file verified: only for these does the card show the licence's own fields.
_VERIFIED = (licence.ACTIVE, licence.INACTIVE, licence.NOT_YET_VALID, licence.EXPIRED)


def _date_text(moment):
    from services.locale_service import format_ldate
    return format_ldate(moment, 'yMMMd')


def licence_sentence(state):
    """Why the licence stands as it does, in the request's language; None when there is nothing to explain (active).

    `state` is `licence_status()`'s. Fixed sentences and dates only: nothing of the licence file but what verified, and
    nothing of a 402's body beyond its known reason code.
    """
    status = state['status']
    if status == licence.NOT_INSTALLED:
        if state['required']:
            return str(REASON_TEXTS[client.LICENCE_MISSING])
        return gettext('No licence is installed, and this installation does not require one.')
    if status == licence.INVALID:
        if state['reason'] == licence.CLOCK_ROLLBACK:
            return licence.clock_rollback_text(state)
        return gettext('The installed licence no longer verifies. %(reason)s', reason=licence.refusal_text(
            state['reason']))
    if status == licence.NOT_YET_VALID:
        return gettext('The licence is valid from %(date)s.', date=_date_text(state['since']))
    if status == licence.EXPIRED:
        return gettext('The licence expired on %(date)s.', date=_date_text(state['since']))
    if status == licence.INACTIVE:
        return str(SERVICE_REASON_TEXTS.get(state['reason'], REASON_TEXTS[client.PAYMENT_REQUIRED]))
    return None


def licence_view(state):
    """What the card's Licence section draws, from `licence_status()`: the state itself (raw values and datetimes, for
    the template's chips and dates), the sentence, whether the licence's own fields verified, and its rights."""
    verified = state['status'] in _VERIFIED and state['licence'] is not None
    rights = []
    if verified:
        granted = state['licence']['rights']
        rights = [{'name': name, 'label': str(label), 'granted': name in granted}
                  for name, label in RIGHT_LABELS.items()]
    return {'unreadable': False, 'state': state, 'sentence': licence_sentence(state), 'verified': verified,
            'rights': rights}


# ---------------------------------------------------------------------------
# The download
# ---------------------------------------------------------------------------

def size_text(size):
    """A byte count as KB, MB or GB (decimal, as the feed service's sizes are), numbers in the reader's format; None
    when nothing was downloaded or the count is not known (the card says "—"). Under a kilobyte it says so."""
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        return None
    if size < 1_000:
        return '< 1 KB'
    if size < 999_500:
        return f'{format_decimal(round(size / 1000), "#,##0")} KB'
    if size < 1_000_000_000:
        return f'{format_decimal(size / 1_000_000, "#,##0.0")} MB'
    return f'{format_decimal(size / 1_000_000_000, "#,##0.00")} GB'


def host_of(address):
    """`host` or `host:port` of the feed address, or None. Only those two: a login, a path or a query in an address
    that came from the environment never gets to the page."""
    try:
        parts = urlsplit(address.strip()) if isinstance(address, str) else None
        host, port = (parts.hostname, parts.port) if parts is not None else (None, None)
    except ValueError:
        return None
    if not host:
        return None
    host = f'[{host}]' if ':' in host else host
    return f'{host}:{port}' if port else host


def proxy_line(address):
    """The proxy the download's requests go through, as the client's session would choose it from the environment
    (`HTTPS_PROXY`, `NO_PROXY`, `ALL_PROXY`; `requests.utils.get_environ_proxies`), as a sentence. Only the proxy's
    host and port are named: a login in the variable never reaches the page. None without a usable address."""
    import requests.utils
    if not client.is_usable_address(address):
        return None
    base = address.strip()
    try:
        chosen = requests.utils.select_proxy(base, requests.utils.get_environ_proxies(base))
    except Exception:
        logger.warning('[INTEL-FEED] the proxy for the feed address could not be worked out', exc_info=True)
        return None
    if not chosen:
        return gettext('Requests to the feed service go directly: no proxy applies to this address.')
    name = host_of(requests.utils.prepend_scheme_if_needed(chosen, 'http'))
    if not name:
        return None
    return gettext('Requests to the feed service go through the proxy %(proxy)s.', proxy=name)


def next_check(now=None):
    """When the scheduled check runs next, as a sentence: today or tomorrow, at the chain's time (the timetable's,
    Turkey time; the time is passed into the text, never written in it). The first step of the chain is the check."""
    from services.schedule import ZONE, clock, fire_times
    now = _utc(now).astimezone(ZONE)
    at = clock(CHAIN_JOB)
    first = next((moment for moment in fire_times(CHAIN_JOB, now, now + timedelta(days=3))
                  if f'{moment:%H:%M}' == at), None)
    if first is not None and first.date() == now.date():
        return gettext('Next check: today at %(time)s Turkey time.', time=at)
    return gettext('Next check: tomorrow at %(time)s Turkey time.', time=at)


def _run_view(run):
    return {'id': run['id'], 'trigger': run['trigger'], 'status': run['status'], 'reason': run['reason'],
            'started_at': run['started_at'], 'finished_at': run['finished_at'], 'sentence': reason_text(run),
            'latest_sequence': run['latest_sequence'], 'size': size_text(run['bytes_downloaded']),
            'http_status': run['http_status']}


def download_view(status, *, on, address, key_set, now=None):
    """What the card's Download section draws. `status` is `feed_client_status()`; `on` is `download_on()` (the
    switch); `address` the feed address as saved, and `key_set` whether a key is (never its value)."""
    recent = [_run_view(run) for run in status['recent']]
    last = _run_view(status['last']) if status['last'] else None
    failing = last is not None and last['status'] in client.FAILURE_STATUSES
    running = _run_view(status['running']) if status['running'] else None
    if running is not None and running['started_at'] is not None:
        if _utc(now) - running['started_at'] > _running_limit():
            running = None          # the process that held it died: saying "running" would be false
    return {
        'unreadable': False, 'on': on,
        # The switch is on but the address or the key is not set: the run would only record `not_configured`.
        'needs_setup': str(REASON_TEXTS[client.NOT_CONFIGURED]) if on and not (bool(address) and key_set) else None,
        'host': host_of(address), 'proxy': proxy_line(address) if address else None,
        'next_check': next_check(now) if on else None,
        'running': running,
        'last': last, 'failing': failing, 'failing_since': status['failing_since'],
        'failing_count': status['failing_count'], 'recent': recent,
    }


# ---------------------------------------------------------------------------
# The card
# ---------------------------------------------------------------------------

def _utc(now):
    if now is None:
        return datetime.now(timezone.utc)
    return now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now.astimezone(timezone.utc)


def card_shown(session=None, settings=None) -> bool:
    """ONBOARD-01 S5: whether Vuln Intelligence draws the Intel feed card at all. It is drawn where the feed can matter:
    the address and the licence key are both set (`feed_configured`), the Licence section inside the card is drawn
    (`licence_service.section_shown`: a licence in force, or a build that trusts a licence key), or this build trusts a
    feed signing key, so an uploaded package can be accepted without a feed address."""
    from services import intel_feed_keys
    return bool(intel_feed_keys.TRUSTED_KEYS) or licence.section_shown(session) or client.feed_configured(settings)


def build(session, settings=None, *, now=None):
    """The licence, download and runner image parts of the Intel feed card: `{'licence': ..., 'download': ...,
    'runner_image': ...}`. `runner_image` is the feed's offer of a runner image (INT-09 part 7,
    `runner_image_offer_service.offer`), None while the feed is not on or offers none.

    Each part that cannot be read is `{'unreadable': True}`, logged, with the session rolled back (a failed read in
    PostgreSQL leaves a transaction unusable, and the page still has queries to make); the other part is still drawn.
    `settings` defaults to the application's `SettingsService`; the licence key is read there for whether it is set.
    """
    from services.settings_service import SettingsService
    settings = settings or SettingsService()
    now = _utc(now)
    try:
        licence_part = licence_view(licence.licence_status(session, now=now))
    except Exception:
        session.rollback()
        logger.warning('Intel feed card: the licence state could not be read', exc_info=True)
        licence_part = {'unreadable': True}
    try:
        download_part = download_view(
            client.feed_client_status(session), on=client.download_on(settings),
            address=str(settings.get('INTEL_FEED_URL') or '').strip(),
            key_set=bool(str(settings.get('INTEL_FEED_LICENCE_KEY') or '').strip()), now=now)
    except Exception:
        session.rollback()
        logger.warning('Intel feed card: the download state could not be read', exc_info=True)
        download_part = {'unreadable': True}
    try:
        from services import runner_image_offer_service
        offer_part = runner_image_offer_service.offer(session, settings)
    except Exception:
        session.rollback()
        logger.warning('Intel feed card: the runner image offer could not be read', exc_info=True)
        offer_part = None
    return {'licence': licence_part, 'download': download_part, 'runner_image': offer_part}


# ---------------------------------------------------------------------------
# The readiness sentence
# ---------------------------------------------------------------------------

def stalled_note(session, *, now=None):
    """INT-03 part 7: the sentence the scan readiness page adds to the OSV-Scanner database row while the intel feed is
    not being downloaded, or None.

    It applies while the download is enabled (`feed_enabled`: the switch, the address and the key) and either the last
    check failed or was stopped by the licence (a skipped check, one that found the lock busy, is neither), or the
    licence is in force and not active. Without this sentence the row's "the intel feed has newer OSV data" note never
    appears while the download is stopped, and reads as "the volume is as new as the feed". The sentence says since
    when (the last check that got through), and why: the licence's sentence when the licence is what stops it, else
    the last check's.

    Advisory only, like the note beside it: the row's status, `ready` and `warnings` are the caller's and stay as they
    are. A state that cannot be read gives None and leaves the caller's transaction as it was (a savepoint).
    """
    try:
        with session.begin_nested():
            if not client.feed_enabled():
                return None
            status = client.feed_client_status(session)
            state = licence.licence_status(session, now=_utc(now))
    except Exception:
        logger.warning('Scan readiness: the intel feed download state could not be read.', exc_info=True)
        return None
    last = status['last']
    blocked = bool(state['in_force'] and state['status'] != licence.ACTIVE)
    failing = bool(last is not None and last['status'] in client.FAILURE_STATUSES)
    if not (blocked or failing):
        return None
    why = licence_sentence(state) if blocked else reason_text(last)
    success = status['last_success']
    since = (success['finished_at'] or success['started_at']) if success else None
    if why is None:
        return None
    if since is not None:
        return gettext('The intel feed has not been downloaded since %(date)s, so newer OSV data would not show here. '
                       '%(reason)s', date=f'{since:%Y-%m-%d}', reason=why)
    return gettext('The intel feed has not been downloaded yet, so newer OSV data would not show here. %(reason)s',
                   reason=why)
