"""Contextual hints (WN-06): now and then, a small card about the page the user is on.

Every hint is written in the WN-04 voice and checked against the code: nothing is described that the app does not do.
A hint belongs to one page (its endpoint), has a kind (use case, edge case, solution), may be limited to roles, and
may name a settings switch (`enabled_by`) that hides it when the feature is off on this install.

When a hint shows (organizer decisions, 2026-09-29):
- never when the admin switched hints off (HINTS_ENABLED) or the user did (dashboard_user.hints_enabled);
- at most once per frequency window: 24 hours, 7 days, or once per session (the user's choice, else the admin's
  HINTS_DEFAULT_FREQUENCY); windows roll from the last hint, since the user's time zone is unknown;
- only kinds the user keeps on, and a hint the user has seen or asked never to see again does not come back;
  "reset what I've seen" brings the seen ones back, not the "never again" ones.

Page views only get a placeholder when a hint is due (`is_due`): the two admin settings, read at most once per
request, the user row the request already loaded, and the session; no hint table is read. The card itself comes from
POST /hints/next, which checks everything again, picks the hint and then claims the user's slot with one conditional
UPDATE (`claim_slot`), so two tabs cannot both show a hint: the request that loses the claim shows nothing and records
nothing. A page with no hint to show never claims.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from flask_babel import lazy_gettext

KINDS = ('use_case', 'edge_case', 'solution')
KIND_LABELS = {
    'use_case': lazy_gettext('Use case'),
    'edge_case': lazy_gettext('Edge case'),
    'solution': lazy_gettext('Solution'),
}
FREQUENCIES = ('daily', 'weekly', 'session')
FREQUENCY_LABELS = {
    'daily': lazy_gettext('At most once a day'),
    'weekly': lazy_gettext('At most once a week'),
    'session': lazy_gettext('Once per sign-in'),
}
WINDOWS = {'daily': timedelta(hours=24), 'weekly': timedelta(days=7)}
DEFAULT_FREQUENCY = 'daily'
SESSION_FLAG = 'hint_shown_this_session'


@dataclass(frozen=True)
class Hint:
    key: str                          # stable, never translated; stored in dashboard_user_hint
    endpoint: str                     # the page it belongs to
    kind: str                         # one of KINDS
    title: object                     # lazy msgid
    body: object                      # lazy msgid
    icon: str                         # Lucide sprite name
    link_endpoint: Optional[str] = None
    roles: tuple = ()                 # empty = every role
    enabled_by: Optional[str] = None  # settings switch; off hides the hint
    doc: Optional[str] = None         # a guide page ('findings/workbench#presets'): the card's "Learn more" (DOCS-INFRA-03)


# First set (WN-06, approved by the organizer 2026-09-29): five pages, every claim checked in the code.
HINTS = (
    Hint('findings-presets', 'dashboard.all_findings', 'use_case',
         lazy_gettext('Presets filter in one click'),
         lazy_gettext('The chips above the table (SLA breached, KEV / High EPSS, Needs triage…) filter in one click. '
                      'Your own filters apply when you press Apply, so the list does not jump while you type.'),
         icon='funnel'),
    Hint('findings-not-listed', 'dashboard.all_findings', 'edge_case',
         lazy_gettext("Can't find a finding?"),
         lazy_gettext('The list shows open findings by default. False positives are under More filters, and the '
                      'False positives page lists them all.'),
         icon='search', link_endpoint='projects.false_positives_list'),
    Hint('my-queue-empty', 'dashboard.my_queue', 'edge_case',
         lazy_gettext('Is your queue empty?'),
         lazy_gettext('My queue shows the projects you have access to: directly, through a team, or through a whole '
                      'product. If a project is missing, ask its owner to add you.'),
         icon='inbox'),
    Hint('my-queue-preset', 'dashboard.my_queue', 'use_case',
         lazy_gettext('Assigned to me, with every filter'),
         lazy_gettext('The "Assigned to me" preset on the Findings page shows the same projects, and you can combine '
                      'it with every other filter.'),
         icon='user-check', link_endpoint='dashboard.all_findings'),
    Hint('triage-order', 'dashboard.triage_queue', 'use_case',
         lazy_gettext('Start with what is overdue'),
         lazy_gettext('Pick "SLA breached" first, then "KEV / High EPSS": overdue findings first, then the ones '
                      'attackers actually use.'),
         icon='timer'),
    Hint('triage-scope', 'dashboard.triage_queue', 'edge_case',
         lazy_gettext('Why only some projects?'),
         lazy_gettext('The triage queue shows the projects you maintain or own. Admins and security admins see all '
                      'of them.'),
         icon='users'),
    Hint('risk-acceptance-second-person', 'projects.finding_details', 'edge_case',
         lazy_gettext('A risk acceptance needs a second person'),
         lazy_gettext('Someone else approves your request; nobody can approve their own, admins included. You can '
                      'follow it on the Risk acceptances page.'),
         icon='gavel', link_endpoint='projects.risk_acceptances_list'),
    Hint('kev-never-auto-accepted', 'projects.finding_details', 'edge_case',
         lazy_gettext('KEV findings are never accepted automatically'),
         lazy_gettext('A finding on the CISA KEV list is always urgent, and automatic risk-acceptance rules skip '
                      'urgent findings.'),
         icon='flame'),
    Hint('ai-assessment', 'projects.finding_details', 'solution',
         lazy_gettext('Disagree with the AI?'),
         lazy_gettext("Mark the AI's false-positive suggestion as correct or incorrect. Your assessments decide "
                      'whether automatic false-positive marking may run.'),
         icon='bot', roles=('admin', 'sec_admin'), enabled_by='AI_REVIEW_ENABLED'),
    Hint('scan-one-per-environment', 'manual_scans.run_scan_form', 'edge_case',
         lazy_gettext('One scan per environment at a time'),
         lazy_gettext('While a scan runs for an environment, a second one for it cannot start. Wait for it to '
                      "finish, or cancel it on the scan's page."),
         icon='target', enabled_by='MANUAL_SCAN_ENABLED'),
    # RUNSCAN-01: checked in the code: `manual_scan_callback_service.repository_closes_old_findings`. A new key, so a
    # person who dismissed the old "A manual scan closes nothing" sees the rule that replaced it.
    Hint('scan-closes-like-ci', 'manual_scans.run_scan_form', 'edge_case',
         lazy_gettext('A whole-repository scan closes what it no longer finds'),
         lazy_gettext('Like a CI upload, a successful scan of the whole repository closes the findings of its stream '
                      'that it does not report. A scan of some subdirectories, or one that failed, closes nothing.'),
         icon='layers', enabled_by='MANUAL_SCAN_ENABLED'),
    Hint('scan-one-stream', 'manual_scans.run_scan_form', 'use_case',
         lazy_gettext('Results in one stream'),
         lazy_gettext('Results arrive under their own "Manual Scan (scanner)" stream; running the same scan again '
                      'does not start a new one.'),
         icon='git-branch', enabled_by='MANUAL_SCAN_ENABLED'),
    # RPT-01 part 4: the scan report form. Checked in the code: the request writes a queued row and the minute sweep
    # (`scan_report_jobs`) draws the PDF; the e-mail carries a link to the report's page and never the file.
    Hint('scan-report-by-email', 'reports.scan_report_new', 'use_case',
         lazy_gettext('The report arrives by link'),
         lazy_gettext('The PDF is made in the background after you queue it. You get an e-mail with a link to the '
                      "report's page when it is ready, and you download it there; the file is never sent by e-mail."),
         icon='mail'),
    # RPT-06 part 4: the comparison form. Checked in the code: `scan_report_delta.bucket_of` puts a finding the target
    # did not hold and that is not fixed at the target in `unseen_open`, never in `fixed` (K3); a scoped run scan
    # re-imports with `close_old_findings=false` (RUNSCAN-01).
    Hint('scan-delta-not-seen-is-not-fixed', 'reports.scan_report_delta_new', 'edge_case',
         lazy_gettext('Not seen is not fixed'),
         lazy_gettext('A finding the later scan did not report, but did not close either, is listed as "Not seen, not '
                      'closed", never as fixed. A manual or narrower scan does not close what it did not look at.'),
         icon='eye-off'),
    # RPT-04 part 3: the report schedules page. Checked in the code: `scan_report_schedule_service.recipients` is the
    # project's owner grantees plus the schedule's creator (an administrator without a grant only as the creator),
    # read again at send time, and the schedule form previews the same call.
    Hint('scan-report-schedule-recipients', 'reports.scan_report_schedules', 'edge_case',
         lazy_gettext('Who gets a scheduled report?'),
         lazy_gettext("The project's owners and the person who set the schedule up: the people who may open the "
                      "report. An administrator who does not own the project gets it only if they set it up. The "
                      "list is read again for every report, and the schedule's form shows who is on it now."),
         icon='mail'),
    # RPT-08 part 4: the product (portfolio) report form. Checked in the code: `scan_report_portfolio.rank_key` orders
    # the environments by risk level, then open Critical, High and KEV findings, and the PDF prints that rule; an
    # environment without a scan run is a `no_run` row ("No scan run"), never left out (K4).
    Hint('scan-report-product-ranking', 'reports.scan_portfolio_report_new', 'use_case',
         lazy_gettext('The riskiest environments come first'),
         lazy_gettext('The report ranks every environment by its risk level, then by its open Critical, High and '
                      'KEV findings, and prints that rule, so anyone can check the order. An environment that was '
                      'never scanned is listed as "No scan run", so a gap in coverage shows.'),
         icon='layers'),
    # AUD-01 part 3: the report request form. Checked in the code: every PDF and Word report prints section 1.2 (scope
    # and methodology) and 1.3 (how the report supports an audit, `scan_report_audit.build`), whose "does not show" list
    # names the ASV scan (PCI DSS 11.3.2), the penetration test (11.4), a certification and a qualified seal; a CSV
    # file has neither section. The guide page is `notifications/using-reports-in-an-audit`.
    Hint('reports-audit-use', 'reports.scan_report_new', 'use_case',
         lazy_gettext('Handing a report to an auditor?'),
         lazy_gettext('A PDF or Word report says in section 1.2 what was scanned and what was not, and in section 1.3 '
                      'what it can and cannot show. It is evidence of your scanning, not a penetration test or an ASV '
                      'scan. The guide lists what an auditor still has to check.'),
         icon='shield-check', doc='notifications/using-reports-in-an-audit'),
)

HINT_ENDPOINTS = frozenset(h.endpoint for h in HINTS)


@dataclass(frozen=True)
class Preferences:
    enabled: bool
    frequency: str
    kinds: tuple
    frequency_is_default: bool


def _settings(settings):
    if settings is None:
        from flask import current_app
        settings = current_app.config.get('SETTINGS_SERVICE')
    return settings


def _admin_settings(settings=None):
    """(HINTS_ENABLED, HINTS_DEFAULT_FREQUENCY) as the admin set them.

    SettingsService has no cache, so each is a system_setting query. With the app's own service they are read once
    per request and kept on the request object, not `g`: `g` belongs to the app context, which tests reuse across
    requests (the same reason as utils.tenant.active_memberships on the multitenancy branch). A service passed in
    explicitly is read directly.
    """
    from flask import has_request_context, request
    use_cache = settings is None and has_request_context()
    if use_cache:
        cached = getattr(request, '_hint_admin_settings', None)
        if cached is not None:
            return cached
    settings = _settings(settings)
    if settings is None:
        values = (True, DEFAULT_FREQUENCY)
    else:
        frequency = (settings.get('HINTS_DEFAULT_FREQUENCY') or '').strip().lower()
        values = (settings.get_bool('HINTS_ENABLED', True),
                  frequency if frequency in FREQUENCIES else DEFAULT_FREQUENCY)
    if use_cache:
        request._hint_admin_settings = values
    return values


def instance_enabled(settings=None):
    """The admin's switch (HINTS_ENABLED, default on). Off wins over every user preference."""
    return _admin_settings(settings)[0]


def default_frequency(settings=None):
    return _admin_settings(settings)[1]


def parse_kinds(value):
    """The kinds stored in dashboard_user.hints_kinds, in KINDS order; NULL means all of them."""
    if value is None:
        return KINDS
    chosen = {part.strip() for part in value.split(',')}
    return tuple(kind for kind in KINDS if kind in chosen)


def preferences(user, settings=None):
    frequency = user.hints_frequency if user.hints_frequency in FREQUENCIES else None
    return Preferences(enabled=user.hints_enabled is not False,
                       frequency=frequency or default_frequency(settings),
                       kinds=parse_kinds(user.hints_kinds),
                       frequency_is_default=frequency is None)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def is_due(user, session, now=None, settings=None):
    """Whether a hint may show now: the admin settings (once per request), the user row and the session.

    Reads no hint table; the page's placeholder is decided here, the card by `pick`.
    """
    if not instance_enabled(settings):
        return False
    prefs = preferences(user, settings)
    if not prefs.enabled or not prefs.kinds:
        return False
    if prefs.frequency == 'session':
        return not session.get(SESSION_FLAG)
    last = user.hints_last_shown_at
    return last is None or (now or _now()) - last >= WINDOWS[prefs.frequency]


def hints_for_page(endpoint, role, settings=None, hints=None):
    """The hints of one page this role can use on this install (role, then `enabled_by`)."""
    from services.whats_new import switches_on
    hints = HINTS if hints is None else hints
    visible = [h for h in hints if h.endpoint == endpoint and (not h.roles or role in h.roles)]
    switches = {h.enabled_by for h in visible if h.enabled_by}
    if switches:
        switched_on = switches_on(switches, _settings(settings))
        visible = [h for h in visible if not h.enabled_by or h.enabled_by in switched_on]
    return visible


def pick(user, endpoint, session, now=None, settings=None, hints=None):
    """The hint to show on this page now, or None. The authoritative check behind POST /hints/next."""
    if not is_due(user, session, now, settings):
        return None
    kinds = preferences(user, settings).kinds
    candidates = [h for h in hints_for_page(endpoint, user.role, settings, hints) if h.kind in kinds]
    if not candidates:
        return None
    from models.dashboard import UserHint
    from models import db
    done = {key for (key,) in db.session.query(UserHint.hint_key).filter(UserHint.user_id == user.id)}
    return next((h for h in candidates if h.key not in done), None)


def _row(user, key):
    from models.dashboard import UserHint
    from models import db
    return db.session.get(UserHint, (user.id, key))


def claim_slot(db_session, user_id, frequency, now):
    """Take the user's one hint slot in a single UPDATE; True when this request won it.

    The check and the write are one statement, so two requests (two tabs) that both found a hint due cannot both
    show one: the second waits for the first's row lock, re-reads the row, finds the slot taken and updates nothing
    (rowcount 0). For daily and weekly the slot is free when the last hint is at least a window old (the same rule as
    `is_due`). For "session" it is free when no hint was shown since the user's last sign-in (`last_login`, set by
    the sign-in); a user without a `last_login` is not guarded (the session flag still is).
    """
    from sqlalchemy import func, or_, update
    from models.dashboard import User
    shown = User.hints_last_shown_at
    if frequency == 'session':
        # `last_login` is written from an aware datetime into a TIMESTAMP WITHOUT TIME ZONE column, so PostgreSQL
        # stored it in the server's TimeZone, while `hints_last_shown_at` is naive UTC. Read the stored value as
        # local time in the server zone (-> timestamptz) and back to naive UTC, so the comparison does not depend on
        # the zone the database runs in.
        signed_in = func.timezone('UTC', func.timezone(func.current_setting('TimeZone'), User.last_login))
        free = or_(shown.is_(None), User.last_login.is_(None), shown < signed_in)
    else:
        free = or_(shown.is_(None), shown <= now - WINDOWS[frequency])
    result = db_session.execute(update(User).where(User.id == user_id, free).values(hints_last_shown_at=now)
                                .execution_options(synchronize_session=False))
    return result.rowcount == 1


def record_shown(user, hint, session, now=None, settings=None):
    """Claim the user's slot and record the hint as shown; False (nothing recorded) when another request won it.

    Called once `pick` found a candidate, so a page without a hint never takes the slot. The claim, the
    dashboard_user_hint row and the commit are one transaction. Both outcomes end it (commit or rollback), which
    expires the loaded user row, so the in-memory `hints_last_shown_at` is the stored one and no later flush writes
    a stale value over the claim.
    """
    from models.dashboard import UserHint
    from models import db
    now = now or _now()
    frequency = preferences(user, settings).frequency
    user_id = user.id
    if not claim_slot(db.session, user_id, frequency, now):
        db.session.rollback()
        if frequency == 'session':
            # A hint has been shown since this sign-in (another tab): this session is done, so the page stops asking.
            session[SESSION_FLAG] = True
        return False
    row = _row(user, hint.key)
    if row is None:
        db.session.add(UserHint(user_id=user_id, hint_key=hint.key, shown_at=now, dismissed=False))
    else:
        row.shown_at = now
    db.session.commit()
    session[SESSION_FLAG] = True
    return True


def dismiss(user, key, now=None):
    """"Never show this one again": kept through "reset what I've seen"."""
    from models.dashboard import UserHint
    from models import db
    row = _row(user, key)
    if row is None:
        db.session.add(UserHint(user_id=user.id, hint_key=key, shown_at=now or _now(), dismissed=True))
    else:
        row.dismissed = True
    db.session.commit()


def reset_seen(user):
    """Seen hints may come back; hints dismissed with "never again" stay hidden."""
    from models.dashboard import UserHint
    from models import db
    removed = (db.session.query(UserHint)
               .filter(UserHint.user_id == user.id, UserHint.dismissed.is_(False))
               .delete(synchronize_session=False))
    user.hints_last_shown_at = None
    db.session.commit()
    return removed


def save_preferences(user, enabled, frequency, kinds):
    """Store the user's choices. `frequency` None = follow the admin default; `kinds` a subset of KINDS."""
    if frequency is not None and frequency not in FREQUENCIES:
        raise ValueError(frequency)
    unknown = set(kinds) - set(KINDS)
    if unknown:
        raise ValueError(sorted(unknown))
    from models import db
    user.hints_enabled = bool(enabled)
    user.hints_frequency = frequency
    user.hints_kinds = None if set(kinds) == set(KINDS) else ','.join(k for k in KINDS if k in kinds)
    db.session.commit()


def counts(user):
    """(seen, dismissed) for the preferences page."""
    from sqlalchemy import func
    from models.dashboard import UserHint
    from models import db
    from services.setup_checklist import CARD_KEY
    # ONBOARD-01: the setup card's "do not show" row lives in this table but is not a hint a person was shown.
    rows = dict(db.session.query(UserHint.dismissed, func.count())
                .filter(UserHint.user_id == user.id, UserHint.hint_key != CARD_KEY)
                .group_by(UserHint.dismissed).all())
    return rows.get(False, 0), rows.get(True, 0)
