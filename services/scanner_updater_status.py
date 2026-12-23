"""K8S-1 A5: is the scanner data updater CronJob keeping the scanner databases fresh?

The scan readiness rule for the scanner databases reads the age of the database *the last scan used*. If the updater
dies and no scan runs, nothing warns, and when one does it is a week late. This module reads the CronJob's own
`status.lastSuccessfulTime` from the Kubernetes API, for the readiness row and the Job Health card.

Read-only, and never stricter than before: the CronJob not existing, the dispatcher's ServiceAccount not being allowed
to read it (403), the API not answering, or an answer that cannot be read each give a *state* here, never an
exception. The page gets a fixed sentence for each (no exception text: SEC-07, SEC-10); the cause goes to the log.

Needed RBAC, in the runner namespace (`MANUAL_SCAN_NAMESPACE`), on the dispatcher's ServiceAccount (a `.k8s` change,
K8S-1 A8; this application does not create it)::

    - apiGroups: ["batch"]
      resources: ["cronjobs"]
      verbs: ["get", "list"]

RUNNER-01 part 4.3: in `runner` dispatch mode (`MANUAL_SCAN_DISPATCH_MODE`) the source is what the runners announce, not
the cluster: `read_runner_status` reads the time each online, not paused runner that keeps scanner data (`scanner_data`
`cache` or `volume`) gave per component in `info.features.scanner_data_updated`, and reports the oldest of them. No
cluster client is built and no CronJob is read in that mode. `direct` mode is unchanged.
"""
import logging
import threading
import time
from datetime import datetime, timedelta, timezone

from flask import current_app
from flask_babel import gettext, ngettext

from services import k8s_scan_job_service as k8s
from services import manual_scan_service as ms

logger = logging.getLogger(__name__)

#: The updater CronJob's name (the K8S-1 scanner data updater CronJob); it lives in the runner
#: namespace. A constant: nobody tunes it.
CRONJOB_NAME = 'scanner-data-updater'
#: The CronJob runs daily; one missed run plus slack is 36 hours (K8S-1 README section 5.4). A constant: nobody
#: tunes it.
MAX_SUCCESS_AGE = timedelta(hours=36)
#: A page load must not wait the dispatcher's usual 20 s on a dead API.
PROBE_TIMEOUT_SECONDS = 5
#: Job Health reads the probe through `read_status_cached`: an answer is kept this long per process, so a slow or
#: dead cluster API costs one wait per minute, not one per page load. Constants: nobody tunes them.
CACHE_TTL_SECONDS = 60
#: An `unknown` answer (the API did not answer, or not in a readable way) is kept briefly, so a recovery shows soon.
FAILURE_CACHE_TTL_SECONDS = 10
#: A cache that outgrows this drops its expired entries (a handful of settings combinations is all there ever is).
CACHE_MAX_ENTRIES = 16

FRESH = 'fresh'
STALE = 'stale'
NEVER = 'never'
SUSPENDED = 'suspended'
NOT_FOUND = 'not_found'
FORBIDDEN = 'forbidden'
UNKNOWN = 'unknown'
NOT_CONFIGURED = 'not_configured'
#: Part 4.3, `runner` mode: no online, not paused runner that keeps scanner data announced a usable time.
NOT_REPORTED = 'not_reported'
#: Part 4.3: where a status came from. A direct-mode status has no `source` key (its dict is what it was).
SOURCE_RUNNERS = 'runners'
#: A time a runner announces that is ahead of this application's clock by more than this is not used: a runner with a
#: clock in the future must not look fresh for ever. Within it, the age is zero (as a CronJob stamp from the future).
RUNNER_CLOCK_SKEW = timedelta(hours=1)
#: The scanner name a person reads for each announced component (the protocol's words are not shown).
COMPONENT_NAMES = {'osv': 'OSV-Scanner', 'trivy-db': 'Trivy', 'trivy-java-db': 'Trivy Java', 'grype': 'Grype',
                   'depcheck': 'Dependency-Check', 'maven': 'Maven'}


def _parse_time(value):
    """An RFC 3339 timestamp from the API as an aware UTC datetime; None when it is missing or unreadable."""
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _result(state, settings, *, last_success=None, age=None, suspended=False):
    return {'state': state, 'name': CRONJOB_NAME, 'namespace': getattr(settings, 'namespace', None),
            'last_success': last_success, 'age': age, 'suspended': suspended, 'checked_at': None}


def read_status(settings=None, *, client=None, now=None):
    """The updater's state as a dict: `state` (one of the constants above), `name`, `namespace`, `last_success`
    (aware datetime or None), `age` (timedelta or None), `suspended`, `checked_at` (when the answer was read, aware
    datetime). Never raises."""
    try:
        status = _read_status(settings, client=client, now=now)
    except Exception:
        # Whatever went wrong, the page that asked is not taken down and the answer is "could not be told".
        logger.warning('Scanner updater status: unexpected failure reading the CronJob.', exc_info=True)
        status = _result(UNKNOWN, settings)
    status['checked_at'] = now or datetime.now(timezone.utc)
    return status


class _ProbeCache:
    """Answers of `read_status`, per key, with an expiry on a monotonic clock. One lock covers the lookup and the
    probe, so the four threads of a gunicorn worker that arrive together on an empty or expired entry make one call
    to the API between them, not four."""

    def __init__(self):
        self.lock = threading.Lock()
        self.entries = {}  # key -> (expires_at, status)

    def clear(self):
        with self.lock:
            self.entries.clear()


_cache_creation_lock = threading.Lock()


def _cache():
    # Per application object: one per process in production, and a test's fresh app starts with an empty cache.
    cache = current_app.extensions.get('scanner_updater_probe_cache')
    if cache is None:
        with _cache_creation_lock:
            cache = current_app.extensions.setdefault('scanner_updater_probe_cache', _ProbeCache())
    return cache


def clear_cache():
    """Forget every kept answer (for the app in context)."""
    _cache().clear()


def _cache_key(settings):
    # What can change the answer: where the API is, which namespace and CronJob, and whether a volume is read.
    return (CRONJOB_NAME, getattr(settings, 'namespace', None), getattr(settings, 'scanner_db_volume', None),
            str(settings._get('MANUAL_SCAN_K8S_API_URL', '')).strip(),
            str(settings._get('MANUAL_SCAN_K8S_TOKEN_FILE', '')).strip())


def read_status_cached(settings=None, *, client=None, now=None, clock=time.monotonic):
    """`read_status`, kept per process for `CACHE_TTL_SECONDS` (`FAILURE_CACHE_TTL_SECONDS` when the answer is
    `unknown`). The dict's `checked_at` is the time of the probe, however many page loads it served. A fresh copy is
    returned each time. Never raises. Readiness probes and tests that want the live answer call `read_status`."""
    settings = settings or ms.get_settings()
    try:
        key = _cache_key(settings)
        cache = _cache()
    except Exception:
        logger.warning('Scanner updater status: the probe cache could not be used.', exc_info=True)
        return read_status(settings, client=client, now=now)
    with cache.lock:
        entry = cache.entries.get(key)
        if entry is not None and clock() < entry[0]:
            return dict(entry[1])
        status = read_status(settings, client=client, now=now)
        ttl = FAILURE_CACHE_TTL_SECONDS if status['state'] == UNKNOWN else CACHE_TTL_SECONDS
        moment = clock()
        if len(cache.entries) >= CACHE_MAX_ENTRIES:
            cache.entries = {k: v for k, v in cache.entries.items() if moment < v[0]}
        cache.entries[key] = (moment + ttl, status)
        return dict(status)


def _read_status(settings, *, client, now):
    settings = settings or ms.get_settings()
    # The updater only matters when scans read a volume the updater fills.
    if not ms.parse_scanner_db_volume(getattr(settings, 'scanner_db_volume', '')):
        return _result(NOT_CONFIGURED, settings)
    if not settings.namespace:
        # OSS-01 P4h: no runner namespace is set (it has no default), so there is no CronJob to ask about.
        return _result(NOT_CONFIGURED, settings)
    if client is None:
        try:
            client = k8s.default_client(settings)
        except (ms.ManualScanConflict, OSError):
            logger.warning('Scanner updater status: the Kubernetes API client could not be configured.', exc_info=True)
            return _result(UNKNOWN, settings)
    if not client.available():
        return _result(UNKNOWN, settings)
    # The probe's short timeout is for this call only: an injected or shared client gets its own timeout back.
    original_timeout = getattr(client, 'timeout', None)
    lowered = isinstance(original_timeout, (int, float))
    if lowered:
        client.timeout = min(original_timeout, PROBE_TIMEOUT_SECONDS)
    try:
        cronjob = client.get_cronjob(CRONJOB_NAME, namespace=settings.namespace)
    except k8s.K8sError as exc:
        if exc.status == 403:
            logger.info('Scanner updater status: not allowed to read cronjobs in %s.', settings.namespace)
            return _result(FORBIDDEN, settings)
        logger.warning('Scanner updater status: the Kubernetes API did not answer: %s', exc)
        return _result(UNKNOWN, settings)
    finally:
        if lowered:
            client.timeout = original_timeout
    if not cronjob:
        return _result(NOT_FOUND, settings)

    suspended = bool((cronjob.get('spec') or {}).get('suspend'))
    raw = (cronjob.get('status') or {}).get('lastSuccessfulTime')
    last_success = _parse_time(raw)
    if raw and last_success is None:
        logger.warning('Scanner updater status: lastSuccessfulTime is not a timestamp.')
        return _result(UNKNOWN, settings, suspended=suspended)
    if last_success is None:
        # A CronJob that ships suspended and has never run is a rollout in progress, not a failure.
        return _result(SUSPENDED if suspended else NEVER, settings, suspended=suspended)
    age = (now or datetime.now(timezone.utc)) - last_success
    if age < timedelta(0):
        # The cluster's clock is ahead of the app's: a stamp "from the future" is a fresh success, not -1 hours.
        age = timedelta(0)
    return _result(STALE if age > MAX_SUCCESS_AGE else FRESH, settings, last_success=last_success, age=age,
                   suspended=suspended)


def runner_mode(settings):
    """Whether scans go to pull runners (`MANUAL_SCAN_DISPATCH_MODE=runner`); `direct`, the default, otherwise."""
    return getattr(settings, 'dispatch_mode', None) == ms.DISPATCH_MODE_RUNNER


def announced_dates(info):
    """`{component: aware UTC datetime}` a runner announced, read from its stored `info` with the registry's strict rule
    (`parse_data_dates`), and only when the runner says it keeps scanner data (`cache` or `volume`): a `none` runner
    that sends times anyway is not believed."""
    from services import runner_protocol as protocol
    from services import scan_runner_registry as registry
    features = info.get(protocol.INFO_FEATURES) if isinstance(info, dict) else None
    if not isinstance(features, dict) or features.get(protocol.FEATURE_SCANNER_DATA) not in (
            protocol.SCANNER_DATA_CACHE, protocol.SCANNER_DATA_VOLUME):
        return {}
    return registry.parse_data_dates(features.get(protocol.FEATURE_SCANNER_DATA_UPDATED))


def _runner_result(state, *, runner=None, component=None, last_success=None, age=None, checked_at=None,
                   announcing=0):
    return {'state': state, 'source': SOURCE_RUNNERS, 'name': None, 'namespace': None, 'last_success': last_success,
            'age': age, 'suspended': False, 'checked_at': checked_at, 'runner': runner, 'component': component,
            'announcing': announcing}


def read_runner_status(session=None, *, runners=None, now=None):
    """Part 4.3, `runner` mode: the scanner data's state from what the runners announce, as a dict of the shape
    `read_status` returns plus `source` (`SOURCE_RUNNERS`), `runner` (the runner's name, as an administrator set it),
    `component` (a key of `COMPONENT_NAMES`) and `announcing` (how many runners counted).

    Counted: runners that are not paused and are online now (`scan_runner_registry.runner_status`), that keep scanner
    data and announced at least one usable time. An offline runner's announcement is as old as its last contact and it
    takes no scan, so it is not counted. Of the counted ones the **oldest** time wins (the stalest data a scan could
    read), and its runner and component are named; a tie goes to the runner created first, then to the component order
    of the protocol. `FRESH` within `MAX_SUCCESS_AGE`, else `STALE`; `NOT_REPORTED` when nothing counts. `runners` are
    the rows `dast_runner_gate.runners` gives (the readiness passes the ones it already read); `checked_at` is when the
    named runner last reported. Never raises."""
    now = now or datetime.now(timezone.utc)
    if runners is None:
        from models import db
        from services import dast_runner_gate
        try:
            runners = dast_runner_gate.runners(session)
        except Exception:
            # A failed statement aborts the transaction: the page that asked goes on with a clean one.
            logger.warning('Scanner updater status: the runners could not be read.', exc_info=True)
            (session if session is not None else db.session).rollback()
            return _runner_result(NOT_REPORTED, checked_at=now)
    try:
        return _read_runner_status(runners, now)
    except Exception:
        logger.warning('Scanner updater status: the runners could not be read.', exc_info=True)
        return _runner_result(NOT_REPORTED, checked_at=now)


def _aware(moment):
    if moment is None:
        return None
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)


def _read_runner_status(runners, now):
    from services import runner_protocol as protocol
    from services import scan_runner_registry as registry
    oldest = None
    announcing = 0
    for runner in runners:
        if getattr(runner, 'paused', False) or registry.runner_status(runner, now) != registry.STATUS_ONLINE:
            continue
        dates = {component: moment for component, moment in announced_dates(runner.info).items()
                 if moment <= now + RUNNER_CLOCK_SKEW}
        if not dates:
            continue
        announcing += 1
        component, moment = min(dates.items(),
                                key=lambda item: (item[1], protocol.DATA_COMPONENTS.index(item[0])))
        if oldest is None or moment < oldest[0]:
            oldest = (moment, runner, component)
    if oldest is None:
        return _runner_result(NOT_REPORTED, checked_at=now)
    moment, runner, component = oldest
    age = max(now - moment, timedelta(0))
    return _runner_result(STALE if age > MAX_SUCCESS_AGE else FRESH, runner=runner.name, component=component,
                          last_success=moment, age=age, checked_at=_aware(runner.last_contact_at) or now,
                          announcing=announcing)


def card_status(settings=None, *, session=None, now=None):
    """The Job Health card's status: `read_runner_status` in `runner` mode, `read_status_cached` (the CronJob) in
    `direct` mode. Never raises."""
    settings = settings or ms.get_settings()
    if runner_mode(settings):
        return read_runner_status(session, now=now)
    return read_status_cached(settings, now=now)


def _age_sentence(status):
    hours = int(status['age'].total_seconds() // 3600)
    return ngettext('The CronJob %(name)s last succeeded %(num)d hour ago, at %(when)s.',
                    'The CronJob %(name)s last succeeded %(num)d hours ago, at %(when)s.',
                    hours, name=status['name'], when=f"{status['last_success']:%Y-%m-%d %H:%M} UTC")


def _runner_age_sentence(status, include_runner):
    hours = int(status['age'].total_seconds() // 3600)
    when = f"{status['last_success']:%Y-%m-%d %H:%M}"
    component = COMPONENT_NAMES.get(status['component'], '')
    if include_runner and status.get('runner'):
        return ngettext('The oldest scanner data of the online scan runners is %(num)d hour old: %(component)s on '
                        '%(runner)s, updated %(when)s UTC.',
                        'The oldest scanner data of the online scan runners is %(num)d hours old: %(component)s on '
                        '%(runner)s, updated %(when)s UTC.',
                        hours, component=component, runner=status['runner'], when=when)
    return ngettext('The oldest scanner data of the online scan runners is %(num)d hour old: %(component)s, updated '
                    '%(when)s UTC.',
                    'The oldest scanner data of the online scan runners is %(num)d hours old: %(component)s, updated '
                    '%(when)s UTC.',
                    hours, component=component, when=when)


def runner_stale_advice():
    """Part 4.3: what to look at when a runner's scanner data is old (the readiness row's remediation too)."""
    return gettext("The scanner data of a scan runner is not being refreshed: look at the runner's log, and at the "
                   'scanner data updater when the runner reads a volume.')


def _describe_runners(status, include_runner):
    state = status['state']
    if state == FRESH:
        return gettext('Updating'), 'ok', _runner_age_sentence(status, include_runner)
    if state == STALE:
        return (gettext('Stale'), 'warn',
                f"{_runner_age_sentence(status, include_runner)} {runner_stale_advice()}")
    return (gettext('Unknown'), 'muted',
            gettext('No online scan runner reports the date of the scanner data it keeps.'))


def describe(status, *, include_runner=False):
    """(label, tone, sentence) for the Job Health card, in the viewer's language. `tone`: 'ok', 'warn' or 'muted'.

    A status of `read_runner_status` names the runner only with `include_runner` (the Runners page is an
    administrator's, so is a runner's name); the readiness row never passes it."""
    if status.get('source') == SOURCE_RUNNERS:
        return _describe_runners(status, include_runner)
    state = status['state']
    name, namespace = status['name'], status['namespace']
    if state == FRESH:
        return gettext('Updating'), 'ok', _age_sentence(status)
    if state == STALE:
        return (gettext('Stale'), 'warn',
                f"{_age_sentence(status)} {_stale_advice()}")
    if state == NEVER:
        return (gettext('Never succeeded'), 'warn',
                gettext('The CronJob %(name)s exists but has not completed a run yet.', name=name))
    if state == SUSPENDED:
        return (gettext('Suspended'), 'muted',
                gettext('The CronJob %(name)s is suspended and has not run yet.', name=name))
    if state == NOT_FOUND:
        return (gettext('Not found'), 'muted',
                gettext('There is no CronJob %(name)s in the runner namespace %(namespace)s.',
                        name=name, namespace=namespace))
    if state == FORBIDDEN:
        return (gettext('Unknown'), 'muted',
                gettext('The dispatcher is not allowed to read CronJobs in the runner namespace %(namespace)s. '
                        'Grant get and list on cronjobs in the batch API group to see the updater here.',
                        namespace=namespace))
    if state == NOT_CONFIGURED:
        return (gettext('Not configured'), 'muted',
                gettext('Scans do not read a scanner data volume (MANUAL_SCAN_SCANNER_DB_VOLUME is empty), so no '
                        'updater is expected.'))
    return (gettext('Unknown'), 'muted',
            gettext('The Kubernetes API did not give an answer that could be read.'))


def _stale_advice():
    return gettext('The scanner databases are not being refreshed: look at the last Job of the CronJob in the '
                   'runner namespace.')
