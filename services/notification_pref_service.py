"""A person's own notification preference for scheduled scan report e-mails (RPT-04-F1).

`NativeUserNotificationPref` (`n_user_notification_pref`) has one row per person and scope: `product_id` NULL is the
global default, a project id is that project's own row, which wins over the global one. Three readers use it, and each
reads it differently (the reason this module writes only `custom_reports`, and `custom_scan`/`custom_stale` only to
keep today's value when it has to turn a row into a `custom` one):

* `scan_report_schedule_service.recipients` / `creator_email` (scheduled report e-mails): left out when `level` is
  `disabled`, or `custom` with `custom_reports` false. `global` and `watch` leave the person in.
* `notification_service.NotificationService._is_notified` (scan-import e-mails): `disabled` is out, `custom` follows
  `custom_scan`, anything else (`global`, `watch`, no row) is in.
* `analytics._get_product_contacts` (stale and SLA digests): only `disabled` matters; `custom_stale` and the other
  flags are read by nobody, so a `custom` row is in.

So the switch here turns a person's reports off with a `custom` row whose scan and stale flags are true: for the scan
reader that is `custom_scan=True` (in, as `global` was), for the digest reader a `custom` row is in, as `global` was.
A `disabled` row is never touched: it already switches reports off, and turning it "on" would silently turn on every
other kind of e-mail too.

The only writer is `set_report_emails`; it takes the person, never an id from a request, and writes its audit row in
the same transaction (`notification_pref_changed`, no e-mail address in the detail).
"""
from models import db
from models.native import NativeProject, NativeUserNotificationPref

# `report_emails_state()['global']`.
STATE_ON = 'on'
STATE_OFF = 'off'
STATE_ALL_OFF = 'all_off'          # level `disabled`: every notification is off; the switch does not touch it

# `set_report_emails` results.
RESULT_CHANGED = 'changed'
RESULT_UNCHANGED = 'unchanged'
RESULT_ALL_OFF = 'all_off'

AUDIT_ACTION = 'notification_pref_changed'


def reports_allowed(pref):
    """Does this row leave the person in the scheduled report e-mails? The rule `recipients` applies."""
    if pref is None:
        return True
    if pref.level == 'disabled':
        return False
    if pref.level == 'custom' and not pref.custom_reports:
        return False
    return True


def _global_rows(s, user_id):
    return (s.query(NativeUserNotificationPref)
            .filter(NativeUserNotificationPref.user_id == user_id, NativeUserNotificationPref.product_id.is_(None))
            .order_by(NativeUserNotificationPref.id).all())


def report_emails_state(user, *, session=None):
    """What the preferences page shows: `{'global': on|off|all_off, 'projects': [{'id', 'name', 'reports', 'all_off'}]}`.

    `projects` are the person's own project-level rows; each one wins over the global one for its project. Only
    projects the person holds a grant on now are named (`access_service.granted_project_scope`; admin and sec_admin:
    all), so an old row never shows the name of a project they lost access to.
    """
    from services.access_service import granted_project_scope

    s = session if session is not None else db.session
    user_id = user.id
    global_rows = _global_rows(s, user_id)
    if any(row.level == 'disabled' for row in global_rows):
        state = STATE_ALL_OFF
    elif any(not reports_allowed(row) for row in global_rows):
        state = STATE_OFF
    else:
        state = STATE_ON
    rows = (s.query(NativeUserNotificationPref, NativeProject.name)
            .join(NativeProject, NativeProject.id == NativeUserNotificationPref.product_id)
            .filter(NativeUserNotificationPref.user_id == user_id)
            .order_by(NativeProject.name, NativeUserNotificationPref.id).all())
    scope = granted_project_scope(user)
    if scope is not None:
        visible = set(scope)
        rows = [(pref, name) for pref, name in rows if pref.product_id in visible]
    projects = [{'id': pref.product_id, 'name': name, 'reports': reports_allowed(pref),
                 'all_off': pref.level == 'disabled'} for pref, name in rows]
    return {'global': state, 'projects': projects}


def set_report_emails(user, enabled, *, session=None):
    """Turn the person's scheduled report e-mails off or on (their global row), audit, commit.

    Returns `RESULT_CHANGED`, `RESULT_UNCHANGED` (already so; no write and no audit row) or `RESULT_ALL_OFF` (the
    person's global level is `disabled`: nothing is written). Project-level rows are never changed here.
    """
    from utils.audit import human_actor, log_action

    s = session if session is not None else db.session
    try:
        rows = _global_rows(s, user.id)
        if any(row.level == 'disabled' for row in rows):
            return RESULT_ALL_OFF
        changed = False
        previous = rows[0].level if rows else 'none'
        if enabled:
            for row in rows:
                if row.level == 'custom' and not row.custom_reports:
                    row.custom_reports = True
                    changed = True
        else:
            if not rows:
                s.add(NativeUserNotificationPref(user_id=user.id, product_id=None, level='custom', custom_scan=True,
                                                 custom_stale=True, custom_reports=False))
                changed = True
            for row in rows:
                if not reports_allowed(row):
                    continue
                if row.level != 'custom':
                    # `global`, `watch` (and any other level the readers treat as "in"): a `custom` row with the
                    # scan and stale flags on reads the same for scan e-mails and digests; only reports go off.
                    row.level = 'custom'
                    row.custom_scan = True
                    row.custom_stale = True
                row.custom_reports = False
                changed = True
        if not changed:
            return RESULT_UNCHANGED
        log_action(AUDIT_ACTION, target_type='user', target_id=str(user.id),
                   detail=f"scope=global reports={'on' if enabled else 'off'} previous_level={previous}",
                   session=s, commit=False, actor=human_actor(user))
        s.commit()
        return RESULT_CHANGED
    except Exception:
        s.rollback()
        raise
