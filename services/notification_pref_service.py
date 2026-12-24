"""A person's own e-mail notification settings (NOTIF-01; the reports switch of RPT-04-F1 became one of its kinds).

`NativeUserNotificationPref` (`n_user_notification_pref`) has one row per person and scope: `product_id` NULL is the
person's **general setting**, a project id is their **own setting** for that project, which wins over the general one.
No row at all means everything is on.

==========  =======================================================================================================
level       meaning
==========  =======================================================================================================
global      every kind (written for the general setting only; "same as general" on a project is *no* project row)
watch       every kind, for a project whose own setting is All while the general one may be something else
custom      only the kinds whose `custom_*` column is true
disabled    no e-mail about projects
==========  =======================================================================================================

**This module is the only reader and the only writer.** A sender asks `allows(pref, kind)` for a row it got from
`effective_prefs` (one project) or `pick` over `all_prefs` (many projects); nobody else interprets `level`. An unknown
stored level reads as "every kind", as it always did.

`kind` is one of `KINDS`, or None for an e-mail that no kind covers (awaiting-fix messages, the malicious package
alert to project contacts, AI review results, the upload-problem e-mail to project owners): such an e-mail is stopped
by `disabled` alone.

The setting follows the **person**, not the list they are on: the product manager and technical contact fields hold
`n_app_user` rows, matched to an account by e-mail address (`mail_audience`). A project's Extra Email Recipients are a
maintainer's explicit choice and are never asked about.
"""
from typing import NamedTuple

from sqlalchemy import and_, func, or_

from models import db
from models.dashboard import User
from models.native import NativeProject, NativeUserNotificationPref

LEVEL_ALL = 'global'            # the general setting: every kind. On a project it means "same as general": no row.
LEVEL_WATCH = 'watch'           # a project set to All
LEVEL_CUSTOM = 'custom'
LEVEL_OFF = 'disabled'

GENERAL_LEVELS = (LEVEL_ALL, LEVEL_CUSTOM, LEVEL_OFF)
PROJECT_LEVELS = (LEVEL_ALL, LEVEL_WATCH, LEVEL_CUSTOM, LEVEL_OFF)

KIND_SCAN = 'scan'
KIND_STALE = 'stale'
KIND_SLA = 'sla'
KIND_REPORTS = 'reports'
#: The kinds a person ticks under Custom, in the order the page shows them.
KINDS = (KIND_SCAN, KIND_STALE, KIND_SLA, KIND_REPORTS)
_COLUMNS = {KIND_SCAN: 'custom_scan', KIND_STALE: 'custom_stale', KIND_SLA: 'custom_sla',
            KIND_REPORTS: 'custom_reports'}

AUDIT_ACTION = 'notification_pref_changed'


class UnknownProject(LookupError):
    """The project does not exist, or the person holds no grant on it (the two are not told apart)."""


# -- reading --------------------------------------------------------------------------------------------------------

def allows(pref, kind=None):
    """Does the row `pref` (None: no row) let an e-mail of `kind` through? `kind` None: only `disabled` stops it."""
    if kind is not None and kind not in _COLUMNS:
        raise ValueError(f'unknown notification kind {kind!r}')
    if pref is None:
        return True
    if pref.level == LEVEL_OFF:
        return False
    if pref.level == LEVEL_CUSTOM and kind is not None:
        return bool(getattr(pref, _COLUMNS[kind]))
    return True


def _by_scope(rows):
    """{(user_id, project id or None): row}. Two rows for one scope (nothing in the schema forbids them): the newest."""
    return {(row.user_id, row.product_id): row for row in sorted(rows, key=lambda row: row.id)}


def pick(prefs, user_id, project_id):
    """The row that applies to the person on the project, out of `all_prefs`: the project's own, else the general one."""
    own = prefs.get((user_id, project_id)) if project_id is not None else None
    return own if own is not None else prefs.get((user_id, None))


def all_prefs(session):
    """Every stored preference in one query, for a sender that walks many people and projects (`pick`)."""
    return _by_scope(session.query(NativeUserNotificationPref).all())


def _scope_filter(project_id):
    """The rows that can apply on `project_id`: its own and the general one (None: the general one alone)."""
    general = NativeUserNotificationPref.product_id.is_(None)
    return general if project_id is None else or_(general, NativeUserNotificationPref.product_id == project_id)


def effective_prefs(session, user_ids, project_id):
    """{user_id: the row that applies on `project_id`} in one query; a person without a row has no entry.
    `project_id` None: the general settings alone (an e-mail that is not about one project)."""
    user_ids = list(user_ids)
    if not user_ids:
        return {}
    prefs = _by_scope(session.query(NativeUserNotificationPref)
                      .filter(NativeUserNotificationPref.user_id.in_(user_ids), _scope_filter(project_id)).all())
    chosen = {user_id: pick(prefs, user_id, project_id) for user_id in user_ids}
    return {user_id: pref for user_id, pref in chosen.items() if pref is not None}


def address_key(address):
    """How two addresses are compared: trimmed, case ignored. '' for anything that is not text."""
    return address.strip().lower() if isinstance(address, str) else ''


def mail_audience(session, project_id, kind, *, user_ids, contact_addresses=()):
    """The accounts behind a project's recipients and the addresses that refuse `kind`: `(users, refused)`.

    `user_ids` are the project's grantees, `contact_addresses` those of its product manager and technical contact.
    `users` is {id: User} for the grantees that exist. `refused` holds `address_key`s: an address is refused when an
    account with it says no, whichever list the account or the address is on, so dropping one entry of a person never
    lets another entry of theirs through. One query, however many people there are.
    """
    user_ids = set(user_ids)
    contacts = {address_key(address) for address in contact_addresses} - {''}
    wanted = []
    if user_ids:
        wanted.append(User.id.in_(user_ids))
    if contacts:
        wanted.append(func.lower(func.trim(User.email)).in_(contacts))
    if not wanted:
        return {}, set()
    found = (session.query(User, NativeUserNotificationPref)
             .outerjoin(NativeUserNotificationPref, and_(NativeUserNotificationPref.user_id == User.id,
                                                         _scope_filter(project_id)))
             .filter(or_(*wanted)).all())
    accounts = {account.id: account for account, _pref in found}.values()
    prefs = _by_scope(pref for _account, pref in found if pref is not None)
    refused = {address_key(account.email) for account in accounts
               if not allows(pick(prefs, account.id, project_id), kind)}
    return {account.id: account for account in accounts if account.id in user_ids}, refused - {''}


# -- what the page shows --------------------------------------------------------------------------------------------

class Setting(NamedTuple):
    """One scope as the page draws it. `level` is one of the levels above; `kinds` are the ticked ones (all of them
    unless the level is custom, so choosing Custom starts from "everything on")."""
    level: str
    kinds: tuple


class ProjectSetting(NamedTuple):
    project_id: int
    name: str                   # None: the person holds no grant on the project any more, so it is not named
    level: str
    kinds: tuple


class Settings(NamedTuple):
    general: Setting
    projects: tuple             # of ProjectSetting, by name, the unnamed ones last

    def project(self, project_id):
        """The person's own setting for the project, or "same as general" when they have none."""
        for row in self.projects:
            if row.project_id == project_id:
                return Setting(row.level, row.kinds)
        return Setting(LEVEL_ALL, KINDS)


def _ticked(row):
    return tuple(kind for kind in KINDS if allows(row, kind)) if row.level == LEVEL_CUSTOM else KINDS


def _general_level(row):
    return row.level if row is not None and row.level in (LEVEL_CUSTOM, LEVEL_OFF) else LEVEL_ALL


def _project_level(row):
    return row.level if row.level in (LEVEL_CUSTOM, LEVEL_OFF) else LEVEL_WATCH


def settings_of(user, *, session=None):
    """The person's general setting and every project setting of theirs. A project they hold no grant on now
    (`access_service.granted_project_scope`; admin and sec_admin: all) comes without its name."""
    from services.access_service import granted_project_scope

    s = session if session is not None else db.session
    found = (s.query(NativeUserNotificationPref, NativeProject.name)
             .outerjoin(NativeProject, NativeProject.id == NativeUserNotificationPref.product_id)
             .filter(NativeUserNotificationPref.user_id == user.id).all())
    names = {pref.product_id: name for pref, name in found}
    rows = _by_scope(pref for pref, _name in found)
    general = rows.pop((user.id, None), None)
    scope = granted_project_scope(user) if rows else None
    projects = [ProjectSetting(row.product_id,
                               names[row.product_id] if scope is None or row.product_id in scope else None,
                               _project_level(row), _ticked(row)) for row in rows.values()]
    projects.sort(key=lambda p: (p.name is None, (p.name or '').lower(), p.project_id))
    return Settings(Setting(_general_level(general), _ticked(general) if general is not None else KINDS),
                    tuple(projects))


# -- writing --------------------------------------------------------------------------------------------------------

def _checked_kinds(kinds):
    chosen = set(kinds or ())
    if not chosen <= set(KINDS):
        raise ValueError('unknown notification kind')
    return tuple(kind for kind in KINDS if kind in chosen)


def _rows_of(s, user_id, project_id):
    scope = (NativeUserNotificationPref.product_id.is_(None) if project_id is None
             else NativeUserNotificationPref.product_id == project_id)
    return (s.query(NativeUserNotificationPref)
            .filter(NativeUserNotificationPref.user_id == user_id, scope)
            .order_by(NativeUserNotificationPref.id).all())


def _commit(s, user, project_id, level, kinds):
    from utils.audit import human_actor, log_action
    scope = 'global' if project_id is None else f'project:{project_id}'
    ticked = (','.join(kinds) or 'none') if level == LEVEL_CUSTOM else '-'
    log_action(AUDIT_ACTION, target_type='user', target_id=str(user.id),
               detail=f'scope={scope} level={level} kinds={ticked}', session=s, commit=False, actor=human_actor(user))
    s.commit()


def _store(s, user, project_id, rows, level, kinds):
    """Make `rows` (the scope's rows, oldest first) the one row `level`/`kinds`, audit, commit. The newest row stays,
    because it is the one the readers follow; its older twins go."""
    if rows:
        row = rows[-1]
        for twin in rows[:-1]:
            s.delete(twin)
    else:
        row = NativeUserNotificationPref(user_id=user.id, product_id=project_id)
        s.add(row)
    row.level = level
    for kind in KINDS:
        setattr(row, _COLUMNS[kind], level != LEVEL_CUSTOM or kind in kinds)
    _commit(s, user, project_id, level, kinds)


def set_global(user, level, kinds=(), *, session=None):
    """Save the person's general setting; True when something changed. `kinds` counts for `custom` only and may be
    empty there. An unknown level or kind is a ValueError. The row and its audit row commit together; the same choice
    again writes neither."""
    s = session if session is not None else db.session
    if level not in GENERAL_LEVELS:
        raise ValueError('unknown notification level')
    kinds = _checked_kinds(kinds)
    try:
        rows = _rows_of(s, user.id, None)
        current = rows[-1] if rows else None
        if _general_level(current) == level and (level != LEVEL_CUSTOM or _ticked(current) == kinds):
            return False
        _store(s, user, None, rows, level, kinds)
        return True
    except Exception:
        s.rollback()
        raise


def set_project(user, project_id, level, kinds=(), *, session=None):
    """Save the person's own setting for one project; True when something changed. `global` ("same as my general
    setting") removes it. `UnknownProject` for a project the person holds no grant on, except that a setting they
    already have can always be removed. Otherwise as `set_global`."""
    from services.access_service import granted_project_scope

    s = session if session is not None else db.session
    if level not in PROJECT_LEVELS:
        raise ValueError('unknown notification level')
    kinds = _checked_kinds(kinds)
    try:
        rows = _rows_of(s, user.id, project_id)
        if not (rows and level == LEVEL_ALL):
            scope = granted_project_scope(user)
            if (scope is not None and project_id not in scope) or s.get(NativeProject, project_id) is None:
                raise UnknownProject(project_id)
        if level == LEVEL_ALL:
            if not rows:
                return False
            for row in rows:
                s.delete(row)
            _commit(s, user, project_id, level, kinds)
            return True
        current = rows[-1] if rows else None
        if current is not None and _project_level(current) == level and (
                level != LEVEL_CUSTOM or _ticked(current) == kinds):
            return False
        _store(s, user, project_id, rows, level, kinds)
        return True
    except Exception:
        s.rollback()
        raise
