"""INTEL-ON-01: the threat intelligence question of an installation, and its answer.

A new installation downloads no EPSS, KEV or advisory data until somebody turns the two switches on. This asks an
admin or a security admin, on the pages that include `templates/setup/_intel_question.html`, and draws what each
source is, where it comes from (the current settings) and what has been loaded so far.

- **The question is open** while there is no decision, at least one of the two switches is off and the intel feed is not
  on. Nothing is requested from anywhere until it is answered; "off" changes no switch.
- **The decision** is one `system_setting` row (`DECISION_KEY`, state the application keeps, not a setting:
  `setting_key_policy.APP_STATE`). It is written in one transaction with the switches it turns on and their audit rows,
  after them: an answer is stored whole or not at all, and a failed one leaves the question open. Two answers at once
  cannot both be stored (the row's primary key).
- **"on"** then starts the first download (`intel_chain_service.start_first_fetch`): the chain's own two steps, with
  their claims and `job_run` records. After it the card shows one line per source, read from the ingest log and the
  steps' runs; nothing about progress is stored. The card goes away when both steps have succeeded on or after the day
  of the answer (or their switch has been turned off again), and after `STATUS_WINDOW` in any case: from then on Job
  health reports the nightly runs.
- **Reads fail closed:** a setting that cannot be read gives no card, never a question asked on a guess.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert

logger = logging.getLogger(__name__)

#: The answer, 'on' or 'off'. No row: nobody has answered.
DECISION_KEY = 'THREAT_INTEL_DOWNLOADS_DECISION'
ON = 'on'
OFF = 'off'
CHOICES = (ON, OFF)

EPSS_KEV_SWITCH = 'VULN_INTEL_AUTO_FETCH_ENABLED'
ADVISORY_SWITCH = 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED'
#: What "on" turns on, and nothing else (owner answer S3 a).
SWITCHES = (EPSS_KEV_SWITCH, ADVISORY_SWITCH)

#: The chain steps that download for each switch (their `job_run` names).
EPSS_KEV_STEP = 'vuln_intel_fetch'
ADVISORY_STEP = 'advisory_intel_fetch'
STEP_SWITCHES = ((EPSS_KEV_STEP, EPSS_KEV_SWITCH), (ADVISORY_STEP, ADVISORY_SWITCH))

#: How long after the answer the status card may be drawn at all.
STATUS_WINDOW = timedelta(days=7)
#: A download still unfinished, or not started, after this long is said to be so, with the Fetch now link.
STALLED_AFTER = timedelta(hours=1)

#: `Card.mode`.
ASK = 'ask'
STATUS = 'status'

#: `Source.status` (status mode only).
LOADED = 'loaded'
DOWNLOADING = 'downloading'
FAILED = 'failed'
UNFINISHED = 'unfinished'
MISSING = 'missing'
SWITCHED_OFF = 'off'

#: What `answer()` did.
RECORDED = 'recorded'
ALREADY_ANSWERED = 'already_answered'
NOT_ASKED = 'not_asked'
NOT_STARTED = 'not_started'     # recorded and on, but the download thread could not be started

#: source key -> the `n_vuln_intel_ingest_log.source` its loads are written under.
_LOG_SOURCES = {'epss': 'epss', 'kev': 'kev', 'osv': 'advisory'}


@dataclass(frozen=True)
class Source:
    """One of the three downloads as the card draws it."""

    key: str                                # 'epss', 'kev' or 'osv'
    host: str                               # where the current settings point: host[:port], never a credential
    switch_on: bool
    status: str = ''
    loaded_at: Optional[datetime] = None    # the last load, from a download or an upload
    mode: str = ''                          # 'auto' or 'manual'
    records: int = 0


@dataclass(frozen=True)
class Card:
    mode: str                               # ASK or STATUS
    sources: tuple
    time: str = ''                          # the nightly chain's clock time
    ecosystems: tuple = ()
    every_ecosystem: bool = True

    @property
    def has_data(self) -> bool:
        return any(source.loaded_at for source in self.sources)


def may_answer(user) -> bool:
    """An admin or a security admin, and never the shared account of a public demo (it reads pages as a security admin,
    services/demo_mode.py)."""
    from services import demo_mode
    from services.setup_checklist import is_staff
    return is_staff(user) and not demo_mode.is_shared_account(user)


# -- reads -------------------------------------------------------------------------------------------------------------

def _settings(settings):
    if settings is not None:
        return settings
    from flask import current_app
    service = current_app.config.get('SETTINGS_SERVICE')
    if service is None:
        from services.settings_service import SettingsService
        service = SettingsService()
    return service


def _prefetch(settings):
    """One query for the rows the card reads; the strict reads below then answer from the request's memo. A failure
    here memoises nothing, so the strict read after it asks again and raises."""
    settings.get_many([DECISION_KEY, EPSS_KEV_SWITCH, ADVISORY_SWITCH, 'INTEL_FEED_ENABLED', 'VULN_INTEL_EPSS_URL',
                       'VULN_INTEL_KEV_URL', 'VULN_INTEL_OSV_BASE_URL', 'VULN_INTEL_ADVISORY_ECOSYSTEMS'])


def _decision(settings) -> str:
    return str(settings.get_strict(DECISION_KEY) or '').strip()


def _switch(settings, key) -> bool:
    from services.setting_registry import default_of
    from services.settings_service import parse_bool
    return parse_bool(settings.get_strict(key), default_of(key), key=key)


def _feed_on(settings) -> bool:
    from services.intel_feed_client import feed_enabled
    return feed_enabled(settings, strict=True)


def _text(settings, key) -> str:
    from services.setting_registry import default_of
    return str(settings.get_strict(key) or default_of(key))


def _host(url) -> str:
    """host[:port] of a configured address, without a user name, a password, a path or a query."""
    try:
        parts = urlsplit(str(url or '').strip())
        host, port = parts.hostname or '', parts.port
    except ValueError:
        return ''
    if ':' in host:
        host = f'[{host}]'
    return f'{host}:{port}' if host and port else host


def _ecosystems(settings):
    """(the OSV ecosystems the download reads now, whether that is all of them)."""
    from services.advisory_ecosystems import OSV_ECOSYSTEMS, osv_ecosystem_name
    configured = [e.strip() for e in _text(settings, 'VULN_INTEL_ADVISORY_ECOSYSTEMS').split(',') if e.strip()]
    names = tuple(dict.fromkeys(osv_ecosystem_name(e) for e in configured or OSV_ECOSYSTEMS))
    return names, {osv_ecosystem_name(e) for e in OSV_ECOSYSTEMS} <= set(names)


def _utc(value):
    """A stored (naive UTC) time as an aware one; None stays None."""
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _last_loads(session) -> dict:
    """{source key: (loaded at, mode, record count)}: the newest ingest log row of each source."""
    from models.native import NativeVulnIntelIngestLog as Log
    rows = session.execute(
        select(Log.source, Log.created_at, Log.mode, Log.record_count)
        .where(Log.source.in_(tuple(_LOG_SOURCES.values())))
        .distinct(Log.source)
        .order_by(Log.source, Log.created_at.desc(), Log.id.desc())).all()
    by_log = {row.source: (_utc(row.created_at), row.mode, int(row.record_count or 0)) for row in rows}
    return {key: by_log[source] for key, source in _LOG_SOURCES.items() if source in by_log}


def _advisory_records(session, since) -> int:
    """The mappings the advisory loads wrote from `since` on: each ecosystem's archive writes a row of its own."""
    from models.native import NativeVulnIntelIngestLog as Log
    return int(session.execute(
        select(func.coalesce(func.sum(Log.record_count), 0))
        .where(Log.source == _LOG_SOURCES['osv'], Log.created_at >= since.replace(tzinfo=None))).scalar() or 0)


def _sources(session, settings, switches) -> tuple:
    loads = _last_loads(session)
    urls = {'epss': _text(settings, 'VULN_INTEL_EPSS_URL'), 'kev': _text(settings, 'VULN_INTEL_KEV_URL'),
            'osv': _text(settings, 'VULN_INTEL_OSV_BASE_URL')}
    sources = []
    for key, url in urls.items():
        loaded_at, mode, records = loads.get(key, (None, '', 0))
        switch = ADVISORY_SWITCH if key == 'osv' else EPSS_KEV_SWITCH
        sources.append(Source(key, _host(url), switches[switch], loaded_at=loaded_at, mode=mode,
                              records=records))
    return tuple(sources)


def _card_of(mode, sources, settings) -> Card:
    from services.schedule import clock
    ecosystems, every = _ecosystems(settings)
    return Card(mode, tuple(sources), clock('intel_chain_job'), ecosystems, every)


def _status_of(source, run, decided_at, now) -> str:
    """One source's state, from its last load and the newest run of its step since the day of the answer."""
    if not source.switch_on:
        return SWITCHED_OFF
    if run is None:
        if source.loaded_at:
            return LOADED
        return DOWNLOADING if now - decided_at < STALLED_AFTER else MISSING
    from services.job_health_service import SUCCESS_STATUSES
    started = _utc(run.started_at)
    if run.status in SUCCESS_STATUSES:
        return LOADED if source.loaded_at else MISSING
    # EPSS and KEV are one file each, so a load written during this run is that source done, whatever becomes of the
    # other. The advisory step writes one per ecosystem and is done only when the run is.
    if source.key != 'osv' and source.loaded_at is not None and source.loaded_at >= started:
        return LOADED
    if run.status == 'running':
        return DOWNLOADING if now - started < STALLED_AFTER else UNFINISHED
    return FAILED


def _progress(session, settings, switches) -> Optional[Card]:
    from models.dashboard import ScheduledJobRun as Run
    from models.dashboard import SystemSetting
    from services.job_health_service import SUCCESS_STATUSES

    decided_at = _utc(session.execute(
        select(SystemSetting.updated_at).where(SystemSetting.key == DECISION_KEY)).scalar())
    now = datetime.now(timezone.utc)
    if decided_at is None or now - decided_at > STATUS_WINDOW:
        return None
    day = decided_at.replace(hour=0, minute=0, second=0, microsecond=0, tzinfo=None)
    rows = session.execute(
        select(Run.job_name, Run.status, Run.started_at)
        .where(Run.job_name.in_((EPSS_KEV_STEP, ADVISORY_STEP)), Run.started_at >= day)
        .order_by(Run.started_at.desc(), Run.id.desc())).all()
    latest, succeeded = {}, set()
    for row in rows:
        latest.setdefault(row.job_name, row)
        if row.status in SUCCESS_STATUSES:
            succeeded.add(row.job_name)
    if all(not switches[switch] or step in succeeded for step, switch in STEP_SWITCHES):
        return None
    sources = []
    for source in _sources(session, settings, switches):
        run = latest.get(ADVISORY_STEP if source.key == 'osv' else EPSS_KEV_STEP)
        status = _status_of(source, run, decided_at, now)
        if status == LOADED and source.key == 'osv':
            since = _utc(run.started_at) if run is not None else \
                source.loaded_at.replace(hour=0, minute=0, second=0, microsecond=0)
            source = replace(source, records=_advisory_records(session, since))
        sources.append(replace(source, status=status))
    return _card_of(STATUS, sources, settings)


def _read_card(session, settings) -> Optional[Card]:
    _prefetch(settings)
    decision = _decision(settings)
    if decision and decision != ON:
        return None
    switches = {key: _switch(settings, key) for key in SWITCHES}
    if not decision and all(switches.values()):
        return None
    if _feed_on(settings):
        return None
    if decision:
        return _progress(session, settings, switches)
    return _card_of(ASK, _sources(session, settings, switches), settings)


def card(session, user, settings=None) -> Optional[Card]:
    """The card for `user`, or None: not somebody who may answer (no query is made for them); nothing to ask or to
    report; or something could not be read (logged, and the page that includes the card is drawn without it)."""
    if not may_answer(user):
        return None
    try:
        return _read_card(session, _settings(settings))
    except Exception as exc:
        logger.warning('[INTEL-ON-01] the threat intelligence card cannot be read.', exc_info=True)
        from services.setup_checklist import _recover
        _recover(session, exc)
        return None


def question_is_open(settings=None) -> bool:
    """Whether the question is waiting for an answer. Raises when a setting cannot be read."""
    settings = _settings(settings)
    _prefetch(settings)
    if _decision(settings) or all([_switch(settings, key) for key in SWITCHES]):
        return False
    return not _feed_on(settings)


# -- the answer --------------------------------------------------------------------------------------------------------

def _stage_on(settings, key, actor):
    """One switch turned on in the open transaction, with the audit row the settings page writes for it."""
    from models import db
    from services import setting_registry as registry
    from utils.audit import log_action

    spec = registry.spec_for(key)
    before, source = registry.current(spec)
    value = registry.stored(spec, True)
    settings.stage(key, value)
    log_action('settings_update', target_type='setting', target_id=key, actor=actor, session=db.session, commit=False,
               detail=f'{key}: {registry.shown(spec, before)} ({source}) → {registry.shown(spec, value)} (database)')


def _record(choice, actor, settings) -> str:
    from models import db
    from models.dashboard import SystemSetting
    from utils.audit import commit_audited_transaction

    # The strict reads: nothing is changed on a guess.
    if _feed_on(settings):
        return NOT_ASKED
    if db.session.execute(select(SystemSetting.key).where(SystemSetting.key == DECISION_KEY)).first():
        return ALREADY_ANSWERED
    if choice == ON:
        for key in SWITCHES:
            if not _switch(settings, key):
                _stage_on(settings, key, actor)
        db.session.flush()
    # After the switches, in the same transaction. A second answer arriving meanwhile waits on the primary key, inserts
    # nothing and takes its own staged rows back.
    written = db.session.execute(
        insert(SystemSetting)
        .values(key=DECISION_KEY, value=choice, is_secret=False, updated_at=datetime.now(timezone.utc))
        .on_conflict_do_nothing(index_elements=[SystemSetting.key])
        .returning(SystemSetting.key)).first()
    if written is None:
        db.session.rollback()
        return ALREADY_ANSWERED
    commit_audited_transaction('threat_intel_decision', target_type='setting', target_id=DECISION_KEY,
                               detail=f'Threat intelligence downloads: {choice}', session=db.session, actor=actor)
    return RECORDED


def answer(choice, actor) -> str:
    """Store the answer (`ON` or `OFF`) of `actor` (an audit actor) and, for "on", start the first download. Returns
    what happened. A failure to store raises, with nothing changed."""
    from flask import current_app
    from models import db

    if choice not in CHOICES:
        raise ValueError('choice must be on or off')
    app = current_app._get_current_object()
    try:
        outcome = _record(choice, actor, _settings(None))
    except Exception:
        db.session.rollback()
        raise
    if outcome != RECORDED or choice != ON:
        return outcome
    from services import intel_chain_service
    try:
        intel_chain_service.start_first_fetch(app)
    except Exception:
        logger.error('[INTEL-ON-01] the first download could not be started; the nightly chain will run it.',
                     exc_info=True)
        return NOT_STARTED
    return RECORDED
