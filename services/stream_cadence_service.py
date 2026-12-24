"""Streams that missed their own rhythm ("late"), and the daily upload-health digest (SCANS-10, second half).

A stream is the four-field identity close-old uses (`DedupService.scan_stream_filters`, branch left out):
environment, scanner, title, service. Every import opens a new NativeTest, so a test is never a stream.

Late, as decided with production numbers (plan "Prod sonuçları", 2026-09-29):
- imports of one stream less than 30 minutes apart are one run (amd64/arm64 pairs, retries);
- the history is the last N intervals between runs (`STREAM_LATE_HISTORY_RUNS`, 8), looked up over 90 days;
- only regular streams are judged: exactly N intervals and p75 <= 3 x max(p25, 1 h). Tag-release and dev-push
  streams are event-driven, fail this gate and are never late;
- late when now - last import > max(floor, k x median) (`STREAM_LATE_FLOOR_HOURS` 48, `STREAM_LATE_K` 3),
  and only while the last import is at most 30 days old. After that the stream belongs to the orphan sweep
  (a sibling exists) or to coverage `stale` (none), so it is never on two lists;
- the clock is any `n_test_import` of the stream, whatever its status: a `format_invalid` run still ran, and its
  failure is coverage's `failed`. Late only says "did not come". A DAST-02 move's twin row is not a run
  (`NativeTestImport.is_scan`).

Late changes nothing: it is computed per request (no table) and never touches a finding.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import func

logger = logging.getLogger(__name__)

HISTORY_SETTING = 'STREAM_LATE_HISTORY_RUNS'
K_SETTING = 'STREAM_LATE_K'
FLOOR_SETTING = 'STREAM_LATE_FLOOR_HOURS'
LATE_ENABLED_SETTING = 'STREAM_LATE_ENABLED'
DIGEST_ENABLED_SETTING = 'UPLOAD_HEALTH_DIGEST_ENABLED'
DIGEST_RECIPIENTS_SETTING = 'UPLOAD_HEALTH_DIGEST_RECIPIENTS'
#: What the last digest reported, JSON in system_setting (not a user setting).
DIGEST_STATE_KEY = 'UPLOAD_HEALTH_DIGEST_STATE'

DEFAULT_HISTORY_RUNS = 8
DEFAULT_K = 3.0
DEFAULT_FLOOR_HOURS = 48.0
LOOKBACK_DAYS = 90
RUN_GAP = timedelta(minutes=30)
REMINDER_AFTER = timedelta(days=7)
REJECTION_WINDOW = timedelta(hours=24)
CACHE_SECONDS = 300


@dataclass(frozen=True)
class LateParams:
    history_runs: int = DEFAULT_HISTORY_RUNS
    k: float = DEFAULT_K
    floor_hours: float = DEFAULT_FLOOR_HOURS
    enabled: bool = True

    @classmethod
    def from_settings(cls, settings=None) -> 'LateParams':
        from services.settings_service import SettingsService, parse_bool
        settings = settings if settings is not None else SettingsService()

        def number(key, default, cast, minimum):
            try:
                value = cast(str(settings.get(key, '') or '').strip())
            except (TypeError, ValueError):
                return default
            return value if value >= minimum and math.isfinite(value) else default
        return cls(history_runs=number(HISTORY_SETTING, DEFAULT_HISTORY_RUNS, int, 3),
                   k=number(K_SETTING, DEFAULT_K, float, 1.0),
                   floor_hours=number(FLOOR_SETTING, DEFAULT_FLOOR_HOURS, float, 1.0),
                   enabled=parse_bool(settings.get(LATE_ENABLED_SETTING), True, key=LATE_ENABLED_SETTING))


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _percentile(values, q):
    """PostgreSQL's percentile_cont: linear interpolation over the sorted values (the production queries used it)."""
    ordered = sorted(values)
    position = q * (len(ordered) - 1)
    low, high = math.floor(position), math.ceil(position)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def assess(imports, *, now, params: LateParams):
    """Judge one stream from its import times. None when it is not regular or not late, else the numbers.

    `imports` is every import time of the stream in the lookback, any order.
    """
    from services.scan_stream_service import DEFAULT_STALE_DAYS
    times = sorted(imports)
    if not times:
        return None
    runs, previous = [], None
    for t in times:
        if previous is None or t - previous > RUN_GAP:
            runs.append(t)
        previous = t
    hours = [(b - a).total_seconds() / 3600 for a, b in zip(runs, runs[1:])]
    if len(hours) < params.history_runs:
        return None
    history = hours[-params.history_runs:]
    p25, median, p75 = (_percentile(history, q) for q in (0.25, 0.5, 0.75))
    if p75 > 3 * max(p25, 1.0):
        return None
    last = times[-1]
    gap_hours = (now - last).total_seconds() / 3600
    threshold = max(params.floor_hours, params.k * median)
    if gap_hours <= threshold or now - last > timedelta(days=DEFAULT_STALE_DAYS):
        return None
    return {'median_hours': median, 'threshold_hours': threshold, 'last_run': last, 'gap_hours': gap_hours,
            'cadences': gap_hours / median if median else None}


def stream_key(environment_id, scan_tool_id, title, service) -> str:
    """A stream's identity as text (digest state, template hooks). '' and None are one stream here, as in coverage."""
    return json.dumps([environment_id, scan_tool_id, title or '', service or ''], separators=(',', ':'))


def late_streams(session, *, project_ids, environment_id=None, now=None, params: LateParams = None,
                 cache=False) -> list:
    """The late streams of these projects, most rhythms overdue first.

    `project_ids` is the caller's authorized scope; an empty list is "nothing". `cache` keeps the answer for five
    minutes in the shared CACHE, keyed by scope and day (Operations page); the digest and the project page
    compute it fresh.
    """
    from models.native import NativeEnvironment, NativeProject, NativeScanTool, NativeTest, NativeTestImport
    from services.scan_stream_service import StreamKey

    ids = sorted({int(p) for p in project_ids})
    if not ids:
        return []
    params = params or LateParams.from_settings()
    if not params.enabled:
        return []
    now = now or _now()

    store, cache_key = None, None
    if cache:
        store, cache_key = _cache(session, ids, environment_id, now, params)
        if store is not None:
            try:
                hit = store.get(cache_key)
                if hit is not None:
                    return hit
            except Exception:
                store = None

    title, service = func.coalesce(NativeTest.title, ''), func.coalesce(NativeTest.service, '')
    # A DAST-02 move's twin row repeats a moved run's time in the target stream; the stream did not run then.
    query = (session.query(NativeTest.environment_id, NativeTest.scan_tool_id, title, service,
                           NativeTestImport.created)
             .join(NativeTestImport, NativeTestImport.test_id == NativeTest.id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .filter(NativeEnvironment.product_id.in_(ids),
                     NativeTestImport.created >= now - timedelta(days=LOOKBACK_DAYS),
                     NativeTestImport.created <= now, NativeTestImport.is_scan()))
    if environment_id:
        query = query.filter(NativeTest.environment_id == environment_id)
    streams = {}
    for env_id, tool_id, t, s, created in query.all():
        streams.setdefault((env_id, tool_id, t, s), []).append(created)

    late = []
    last_by_tool = {}
    for (env_id, tool_id, t, s), times in streams.items():
        last_by_tool.setdefault((env_id, tool_id), []).append(((t, s), max(times)))
    for key, times in streams.items():
        verdict = assess(times, now=now, params=params)
        if verdict is None:
            continue
        env_id, tool_id, t, s = key
        # A sibling under the same environment and scanner that imported after this stream's last run: the
        # pipeline probably renamed the stream. Only a note; the orphan sweep decides at 30 days.
        renamed = any(other != (t, s) and last > verdict['last_run']
                      for other, last in last_by_tool[(env_id, tool_id)])
        late.append(dict(verdict, environment_id=env_id, scan_tool_id=tool_id, test_title=t or None,
                         service=s or None, key=stream_key(env_id, tool_id, t, s), probably_renamed=renamed,
                         label=StreamKey(env_id, tool_id, t or None, s or None, None).label))

    if late:
        env_rows = dict((e, (p, en)) for e, p, en in session.query(
            NativeEnvironment.id, NativeEnvironment.product_id, NativeEnvironment.name)
            .filter(NativeEnvironment.id.in_({r['environment_id'] for r in late})).all())
        projects = dict(session.query(NativeProject.id, NativeProject.name)
                        .filter(NativeProject.id.in_({p for p, _ in env_rows.values()})).all())
        tools = dict(session.query(NativeScanTool.id, NativeScanTool.name)
                     .filter(NativeScanTool.id.in_({r['scan_tool_id'] for r in late if r['scan_tool_id']})).all())
        for row in late:
            project_id, environment_name = env_rows.get(row['environment_id'], (None, None))
            row.update(project_id=project_id, project_name=projects.get(project_id),
                       environment_name=environment_name, tool_name=tools.get(row['scan_tool_id']))
    late.sort(key=lambda r: (-(r['cadences'] or 0), r['project_name'] or '', r['label']))

    if store is not None:
        try:
            store.set(cache_key, late, timeout=CACHE_SECONDS)
        except Exception:
            pass
    return late


def _cache(session, ids, environment_id, now, params):
    try:
        from flask import current_app, has_app_context
        store = current_app.config.get('CACHE') if has_app_context() else None
        if not store:
            return None, None
        from services.cache_scope_service import scoped_cache_key
        scope = ','.join(str(i) for i in ids) + (f':env:{environment_id}' if environment_id else '')
        name = f'late-streams:{now.date().isoformat()}:{params.history_runs}:{params.k}:{params.floor_hours}:' \
               + hashlib.sha256(scope.encode()).hexdigest()[:16]
        return store, scoped_cache_key(name, session)
    except Exception:
        return None, None


def annotate_coverage(coverage, late, *, shown=5) -> list:
    """Put each late stream's numbers on its Scan coverage row (`late`); return the late streams below the cut."""
    by_key = {r['key']: r for r in late}
    placed = set()
    for row in coverage[:shown]:
        key = stream_key(row.get('environment_id'), row.get('scan_tool_id'), row.get('test_title'), row.get('service'))
        if key in by_key:
            row['late'] = by_key[key]
            placed.add(key)
    return [r for r in late if r['key'] not in placed]


# -- the daily digest -------------------------------------------------------------------------------------------------

def _monitored_project_ids(session):
    """Projects that accept scans: a policy-excluded project's streams would all go late, and nobody can fix that."""
    from models.native import NativeProduct, NativeProject
    from services.project_policy_service import ProjectPolicyService
    excluded, included = ProjectPolicyService.get_exclusion_settings()
    return [pid for (pid,) in session.query(NativeProject.id)
            .outerjoin(NativeProduct, NativeProduct.id == NativeProject.prod_type_id)
            .filter(ProjectPolicyService.active_project_filter(excluded, included)).all()]


def _recipients(session, settings):
    configured = [e.strip() for e in str(settings.get(DIGEST_RECIPIENTS_SETTING, '') or '').split(',') if e.strip()]
    if configured:
        return configured
    from models import User
    return [email for (email,) in session.query(User.email).filter(
        User.role.in_(['admin', 'sec_admin']), User.email.isnot(None), User.email != '').all()]


def _load_state(settings):
    try:
        state = json.loads(settings.get(DIGEST_STATE_KEY, '') or '{}')
        return state if isinstance(state, dict) else {}
    except (TypeError, ValueError):
        return {}


def _owner_audience(session, alerts, exclude_emails) -> list:
    """`[(recipients, alerts)]`: each owner of a project with an alert gets the alerts of the projects they own.

    An owner is an effective `owner` level on the project (a direct grant, the Product's, a team's: the same
    `access_service.get_all_grantees_bulk` answer the access panels use). Addresses in `exclude_emails` (the digest's
    own audience, who already read every alert) are left out, and so is an owner whose own setting for the project is Off
    (NOTIF-01; no kind covers this e-mail). Owners with the same alerts share one mail.
    """
    from models import User
    from services.access_service import get_all_grantees_bulk
    from services.notification_pref_service import all_prefs, allows, pick
    if not alerts:
        return []
    project_ids = sorted({a['project_id'] for a in alerts})
    owners_by_project = {pid: {uid for uid, level in grantees if level == 'owner'}
                         for pid, grantees in get_all_grantees_bulk(project_ids).items()}
    owner_ids = set().union(*owners_by_project.values()) if owners_by_project else set()
    if not owner_ids:
        return []
    email_by_user = {uid: email.strip() for uid, email in session.query(User.id, User.email).filter(
        User.id.in_(owner_ids), User.email.isnot(None), User.email != '').all() if email and email.strip()}
    excluded = {e.strip().lower() for e in exclude_emails if e}
    prefs = all_prefs(session)
    per_email = {}
    for alert in alerts:
        for uid in owners_by_project.get(alert['project_id'], ()):
            email = email_by_user.get(uid)
            if email and email.lower() not in excluded and allows(pick(prefs, uid, alert['project_id'])):
                per_email.setdefault(email.lower(), (email, []))[1].append(alert)
    groups = {}
    for email, owned in per_email.values():
        groups.setdefault(tuple(a['key'] for a in owned), ([], owned))[0].append(email)
    return [(sorted(emails), owned) for emails, owned in groups.values()]


def upload_health_digest(session, *, now=None, send=None, settings=None) -> dict:
    """Email admins the late streams and the new refused uploads -- only when there is something new.

    - Sends when a stream became late that the last digest did not list, or a refused-upload fingerprint appeared
      for the first time in the last 24 hours. The mail lists every late stream (the new ones marked) and those
      new refusals.
    - Nothing new, but late streams still standing and the last digest 7 days old: a reminder (organizer
      decision 4), so a stream late for weeks does not go quiet.
    - Nothing late and nothing new: the state is cleared, so the next late stream notifies again.
    - A failed send returns False and leaves the state as it was, so tomorrow tries again.
    - CIH-01 F1 (owner decision 2026-10-23): a "CI uploads" section lists the project and scanner pairs whose
      uploads went stale or were refused on consecutive days (`ci_upload_health_service.alerts`). A pair is news once,
      when it enters that list, and not again until it has left it: its key stays in the state's `ci` list while it
      holds and drops out when it recovers. The admin mail lists every new pair; each owner of a project with a new
      pair gets their own mail with their projects' pairs only (no late streams, no refusals). A new pair alone
      sends the mail, and never a reminder. The state is saved only when every mail went.
    `send(recipients, late, rejections, reminder=..., ci_alerts=..., owners_only=...)` is injectable for tests and
    must return True/False; the last two arguments are passed only when there is something for them.
    """
    from services.settings_service import SettingsService, parse_bool
    from services.upload_rejection_service import new_rejections
    settings = settings if settings is not None else SettingsService()
    now = now or _now()
    if not parse_bool(settings.get(DIGEST_ENABLED_SETTING), True, key=DIGEST_ENABLED_SETTING):
        return {'sent': False, 'reason': 'disabled', 'late': 0, 'rejections': 0, 'ci_alerts': 0}

    from services.ci_upload_health_service import alerts as ci_alerts_of
    monitored = _monitored_project_ids(session)
    late = late_streams(session, project_ids=monitored, now=now, params=LateParams.from_settings(settings))
    rejections = new_rejections(session, since=now - REJECTION_WINDOW)
    ci_alerts = ci_alerts_of(session, project_ids=monitored, now=now)
    state = _load_state(settings)
    reported_late = set(state.get('late') or [])
    reported_rejections = set(state.get('rejections') or [])
    reported_ci = set(state.get('ci') or [])
    late_keys = [r['key'] for r in late]
    rejection_keys = [r['fingerprint'] for r in rejections]
    ci_keys = [a['key'] for a in ci_alerts]
    new_ci = [a for a in ci_alerts if a['key'] not in reported_ci]
    summary = {'late': len(late), 'rejections': len(rejections), 'ci_alerts': len(ci_alerts)}

    if not late and not rejections and not ci_alerts:
        if state:
            settings.set(DIGEST_STATE_KEY, '')
        return dict(summary, sent=False, reason='empty')

    news = [k for k in late_keys if k not in reported_late] + \
           [k for k in rejection_keys if k not in reported_rejections] + [a['key'] for a in new_ci]
    sent_at = _parse_time(state.get('sent_at'))
    reminder = not news and bool(late) and (sent_at is None or now - sent_at >= REMINDER_AFTER)
    if not news and not reminder:
        # Keep the state in step with what is late now: a stream that recovered and later falls behind again
        # is news again.
        state['late'] = late_keys
        state['rejections'] = [k for k in state.get('rejections') or [] if k in rejection_keys]
        _put_ci(state, ci_keys)
        settings.set(DIGEST_STATE_KEY, json.dumps(state))
        return dict(summary, sent=False, reason='unchanged')

    for row in late:
        row['new'] = row['key'] not in reported_late
    if send is None:
        from services.email_service import send_upload_health_digest as send
    recipients = _recipients(session, settings)
    extra = {'ci_alerts': new_ci} if new_ci else {}
    sent = bool(send(recipients, late, rejections, reminder=reminder, **extra))
    for owners, owned in _owner_audience(session, new_ci, recipients):
        # Every owner mail is tried, so one failing does not keep the others from going out.
        sent = bool(send(owners, [], [], reminder=False, ci_alerts=owned, owners_only=True)) and sent
    if sent:
        saved = {'late': late_keys, 'rejections': rejection_keys, 'sent_at': now.isoformat()}
        _put_ci(saved, ci_keys)
        settings.set(DIGEST_STATE_KEY, json.dumps(saved))
    return dict(summary, sent=sent, reminder=reminder, reason=None if sent else 'send failed')


def _put_ci(state, ci_keys):
    """The pairs standing now, under `ci`; the key is left out while there are none (an older state has no such key)."""
    if ci_keys:
        state['ci'] = ci_keys
    else:
        state.pop('ci', None)


def _parse_time(value):
    try:
        return datetime.fromisoformat(value) if value else None
    except (TypeError, ValueError):
        return None
