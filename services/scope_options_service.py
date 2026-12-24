"""SELECTOR-STD-01 P0: one answer to "which Products, Projects and Environments may this person pick for this action".

A picker (a `<select>`, a combobox, a checkbox list) offers exactly what `options_for(user, action, ...)` returns, and
the route that receives the choice asks `require_offered(options, kind, posted_id)`: the list and the check are one
object, so they cannot drift (internal plan, section 3).

Every action class delegates to the decision that already governs the write; this module adds no permission rule:

==========  ==========================================================================================================
action      decision it reads
==========  ==========================================================================================================
``view``    `access_service.granted_project_scope` (None for admin, sec_admin and manager: every Project; a grant
            family otherwise). A filter never offers more than the page lists.
``scan``    the one rule for "where may this person start a scan": an active Environment with a repository address,
            whose Project is not excluded by `ProjectPolicyService` and where the person holds a level in
            `manual_scan_service.SCAN_START_LEVELS` (`level='maintainer'` for a schedule); a read-only role gets
            nothing. The Run scan page, its POST's scope check and `routes/manual_scans._runnable_environments`
            (SELECTOR-STD-01 P5) all read this class; developers start repository scans, DAST stays maintainer and up
            through `ActionCapabilityService.can_start_dast`.
``schedule``  the Projects a scan schedule may be written for (``kind='project'`` only): the Projects of ``scan`` at
            ``level='maintainer'``, plus the Projects with a live, turned-on ZAP definition the person maintains (a DAST
            definition needs no SCM Environment, DAST-20-C). The schedules page lists exactly these and its POST asks
            `require_offered` (a maintainer Project with neither is no longer accepted: plan finding 2).
``manage``  `access_service.project_scope_at_level` (default level ``maintainer``) for Projects;
            `get_user_portfolio_access_map` at the same level for a Product target (``kind='product'``); admin and
            sec_admin: everything.
``grant``   `access_service.team_grant_scope` (the rule behind `may_grant_team_access`): owner-level targets for a
            team owner, everything for admin and sec_admin.
``token``   `self_service_token_service` (`is_staff`, `product_choices`, `project_choices`): staff pick every Product
            and Project, a po or user the ones `check_target` accepts, a manager nothing.
``assigned``  the Projects the person is actually assigned to: `access_service.request_project_access_map`, the map
            behind My queue (`routes/dashboard._get_user_assigned_product_ids`). No admin bypass and no manager
            read-all: an administrator holds the grants they hold, a manager none (SELECTOR-STD-01 P4).
``read``    the Projects any signed-in, not deactivated account may open: every Project (the baseline viewer of
            `access_service.get_project_access_level`, the rule `require_product_access('viewer')` applies on a
            Project's own pages). For the Environment filter of a Project page, where the Project is the URL's
            (SELECTOR-STD-01 P9). Unlike ``view`` it is not the grant family: a person with no grant still reads.
``upload``  the CI integration wizard's offer (`integration_service.visible_project_ids`, `_visible_product`): admin and
            sec_admin every Product (an empty one too: the first upload creates its Project) and every Project, anyone
            else the Projects they hold a real grant on (the `assigned` map: no baseline viewer, no manager read-all)
            and the Products of those. Only the Product is a picker of the wizard (SELECTOR-STD-01 P10): the Project
            and Environment stay names a pipeline may send for the first time.
``report``  who may request a report (SELECTOR-STD-01 P7), the rule of `services/scan_report_access`: the Projects the
            person owns (`access_service.project_scope_at_level(user, 'owner')`, K1: admin and sec_admin every Project, a
            manager none), the Environments of those, and a Product only as a whole when the person owns every Project in
            it (the evidence-pack rule; a Product they own in part is listed as context and is in ``partial_products``,
            never offered as a target). Report requests are owner-level everywhere: an environment, comparison, schedule or
            evidence pack of a Project nobody else may request.
==========  ==========================================================================================================

The workbench's three tabs are three calls (`routes/dashboard.workbench_project_options`): Findings
``options_for(user, 'view')`` (the filter reader refuses a Project the person holds no grant on, so a grant is what a
Project filter can list), Triage ``options_for(user, 'manage', level='maintainer')`` (the tab's own scope) and My queue
``options_for(user, 'assigned')`` (the tab's own scope).

`[]` is "none", never "no restriction": an empty `ScopeOptions` accepts nothing and `unrestricted` is False. A caller
that wants "everything" (admin) reads `unrestricted`, which is True only where the decision itself said so.

What the lists mean:

* For ``grant`` and ``token`` Products and Projects are independent targets (a grant on a Product is not a grant on
  its Projects), so each list holds exactly the ids the write accepts.
* For ``view``, ``scan`` and ``manage`` with ``kind`` ``project`` or ``environment`` the Products are the parents of
  the offered Projects: a control that narrows the Project list, not a target of its own. With ``manage`` and
  ``kind='product'`` the Products are the Products the person may manage as a whole.
* Environments are loaded only for ``scan`` (they decide which Projects are offered) and for ``kind='environment'``
  with a ``project_id``: the Environments of that one Project, when the Project itself is offered.

Statements per call (measured on the test VM, held as ceilings by `tests/test_scope_options_service.py`): ``view`` 1
for staff and 2 for anyone else (the access map, then the rows); ``manage`` 1 and 2 (a Product target: 2 and 5);
``grant`` 2 and 5; ``token`` 2 and 6; ``scan`` 4 and 5; ``report`` 1 and 2 (an Environment set of one Project: 1 and 2;
the pack's tree with its Environments: 2 and 3). The delegated helpers read the Product and Project grants one
source at a time, which is why ``grant``, ``token`` and a Product ``manage`` need more than the rows. None of them
grows with the number of Projects (also tested).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import NamedTuple, Optional

from sqlalchemy import func, or_
from sqlalchemy.orm import joinedload
from werkzeug.exceptions import abort

from models import db
from models.native import NativeEnvironment, NativeProduct, NativeProject
from services import access_service
from utils.roles import STAFF_ROLES, is_read_only, reads_everything, role_of

ACTIONS = ('view', 'scan', 'schedule', 'manage', 'grant', 'token', 'assigned', 'read', 'upload', 'report')
KINDS = ('product', 'project', 'environment')

#: The default minimum level of ``manage`` (the "maintainer or above" rule of settings and schedules).
MANAGE_DEFAULT_LEVEL = 'maintainer'

#: SELECTOR-STD-01 P1: the most options a picker embeds in the page; above it the control searches the server
#: (`GET /scope/options`) instead. A constant, not a setting (owner answer Q1, 2026-10-25).
SCOPE_EMBED_LIMIT = 300

#: The most rows one `/scope/options` answer carries.
SCOPE_SEARCH_LIMIT = 50

#: The longest search text the endpoint reads.
_MAX_QUERY = 100

#: The largest id the integer columns hold; anything above it is an unknown id, not a database error.
MAX_ID = 2 ** 31 - 1
_MAX_ID = MAX_ID


class ScopeProduct(NamedTuple):
    id: int
    name: str


class ScopeProject(NamedTuple):
    id: int
    name: str
    product_id: Optional[int]
    product_name: str = ''


class ScopeEnvironment(NamedTuple):
    id: int
    name: str
    project_id: Optional[int]


def _coerce_id(value) -> Optional[int]:
    """The integer id behind a posted value, or None. Digits only: no sign, no whitespace inside, no float."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 < value <= _MAX_ID else None
    if isinstance(value, str):
        text = value.strip()
        if text.isascii() and text.isdigit():
            number = int(text)
            return number if 0 < number <= _MAX_ID else None
    return None


@dataclass(frozen=True)
class ScopeOptions:
    """What one person may pick for one action. Immutable; build it once per request and pass it to the control and to
    the POST check. ``total`` is the number of options of the picker's own kind (``kind``)."""

    action: str
    kind: str = 'project'
    products: tuple = ()
    projects: tuple = ()
    environments: tuple = ()
    unrestricted: bool = False
    total: int = 0
    #: Products listed as context only: the person may act on some of their Projects, not on the Product as a whole
    #: (the evidence pack: "You may act on only some of its projects"). Never in ``ids('product')`` and never accepted.
    partial_products: tuple = ()
    _ids: dict = field(init=False, repr=False, compare=False, default_factory=dict)

    def __post_init__(self):
        partial = frozenset(self.partial_products)
        object.__setattr__(self, '_ids', {
            'product': frozenset(row.id for row in self.products if row.id not in partial),
            'project': frozenset(row.id for row in self.projects),
            'environment': frozenset(row.id for row in self.environments),
        })

    @property
    def empty(self) -> bool:
        """True when there is nothing to pick of the picker's own kind: the control shows its empty state."""
        return self.total == 0

    def ids(self, kind: str) -> frozenset:
        _check_kind(kind)
        return self._ids[kind]

    def accepts(self, kind: str, value) -> bool:
        """True when ``value`` (an int or a posted string) is one of the offered ids of ``kind``. The only question a
        POST asks; a non-numeric, zero, negative or out-of-range value is simply not offered."""
        _check_kind(kind)
        number = _coerce_id(value)
        return number is not None and number in self._ids[kind]


_MODELS = {'product': NativeProduct, 'project': NativeProject, 'environment': NativeEnvironment}


def _check_kind(kind):
    if kind not in KINDS:
        raise ValueError(f'kind must be one of {KINDS}, not {kind!r}')


def require_offered(options: ScopeOptions, kind: str, value) -> int:
    """Return the posted id as an int when ``options`` offers it; otherwise abort.

    403 for an id that exists but is outside the set, 404 for one that does not exist (or is not a number), the same
    answers `fpra_list_scope_service` gives. The existence read happens only on a refusal.
    """
    _check_kind(kind)
    number = _coerce_id(value)
    if number is not None and number in options.ids(kind):
        return number
    if number is not None and db.session.get(_MODELS[kind], number) is not None:
        abort(403)
    abort(404)


def rows_of(options: ScopeOptions, kind: str) -> tuple:
    """The offered rows of ``kind`` as the picker draws them (products, projects or environments)."""
    _check_kind(kind)
    products = tuple(row for row in options.products if row.id not in set(options.partial_products))
    return {'product': products, 'project': options.projects, 'environment': options.environments}[kind]


def row_payload(kind: str, row) -> dict:
    """One offered row as the JSON the picker's script reads: the id and name, and the parent it narrows by. Nothing
    beyond what `options_for` returned."""
    if kind == 'product':
        return {'id': row.id, 'name': row.name}
    if kind == 'project':
        return {'id': row.id, 'name': row.name, 'product_id': row.product_id, 'product_name': row.product_name}
    return {'id': row.id, 'name': row.name, 'project_id': row.project_id}


def search_rows(options: ScopeOptions, kind: str, query: str = '', limit: int = SCOPE_SEARCH_LIMIT) -> tuple:
    """``(rows, matched)``: the offered rows of ``kind`` whose name (or, for a Project, its Product's name) contains
    ``query`` (case-insensitive; empty matches all), at most ``limit`` of them in the picker's order, and how many
    matched in all. Reads only the given ``options``, so it can never return an id `options_for` did not."""
    needle = (query or '').strip()[:_MAX_QUERY].casefold()
    matches = []
    for row in rows_of(options, kind):
        haystack = row.name.casefold()
        if kind == 'project':
            haystack += ' ' + (row.product_name or '').casefold()
        if not needle or needle in haystack:
            matches.append(row)
    return matches[:limit], len(matches)


class ScopeGroup(NamedTuple):
    """The Projects offered under one Product, for a picker that groups them (optgroups, the scope list). ``offered``
    is True when the Product itself is an offered target; False when only some of its Projects are (the Product is a
    heading with no box of its own)."""

    product_id: Optional[int]
    product_name: str
    offered: bool
    projects: tuple


def scope_groups(options: ScopeOptions, limit: Optional[int] = None, keep=None) -> list:
    """The offered Products and Projects as `ScopeGroup`s in the picker's order (Product name, case-insensitive).

    Every offered Product is a group (with the offered Projects under it, possibly none); a Project whose Product is not
    offered makes a group with ``offered=False``. ``limit`` caps the number of Projects listed in all (the embed limit)
    and ``keep`` is a Project id that stays listed beyond the cap (the one already chosen); a group left with no Project
    by the cap is dropped unless its Product is itself offered.
    """
    by_product: dict = {}
    for row in options.projects:
        by_product.setdefault(row.product_id, []).append(row)
    listed_ids = {row.id for row in options.products}
    partial_ids = set(options.partial_products)
    entries = [(row.id, row.name, row.id not in partial_ids) for row in options.products]
    entries += [(pid, rows[0].product_name, False) for pid, rows in by_product.items() if pid not in listed_ids]
    kept = _coerce_id(keep)
    taken = 0
    groups = []
    for pid, name, is_offered in sorted(entries, key=lambda item: ((item[1] or '').casefold(), item[0] or 0)):
        rows = []
        for row in by_product.get(pid, ()):
            if limit is None or taken < limit or row.id == kept:
                rows.append(row)
                taken += 1
        if rows or is_offered:
            groups.append(ScopeGroup(pid, name or '', is_offered, tuple(rows)))
    return groups


# -- building blocks -----------------------------------------------------------------------------------------------

def _authenticated(user) -> bool:
    return bool(user is not None and getattr(user, 'is_authenticated', False))


def _is_staff(user) -> bool:
    return role_of(user) in STAFF_ROLES


def _empty(action, kind) -> ScopeOptions:
    return ScopeOptions(action=action, kind=kind)


def _levels_from(level: str) -> tuple:
    if level not in access_service.ACCESS_LEVELS:
        raise ValueError(f'level must be one of {access_service.ACCESS_LEVELS}, not {level!r}')
    return tuple(candidate for candidate in access_service.ACCESS_LEVELS
                 if access_service.ACCESS_LEVELS.index(candidate) >= access_service.ACCESS_LEVELS.index(level))


def _project_rows(project_ids, product_id=None) -> list:
    """The Projects with ids in ``project_ids`` (None: every Project), with their Product, one statement, in the order
    a picker shows them: Product, then Project, case-insensitive. An empty set reads nothing."""
    if project_ids is not None and not project_ids:
        return []
    query = (db.session.query(NativeProject.id, NativeProject.name, NativeProject.prod_type_id, NativeProduct.name)
             .outerjoin(NativeProduct, NativeProduct.id == NativeProject.prod_type_id))
    if project_ids is not None:
        query = query.filter(NativeProject.id.in_(sorted(project_ids)))
    if product_id is not None:
        query = query.filter(NativeProject.prod_type_id == product_id)
    query = query.order_by(func.lower(func.coalesce(NativeProduct.name, '')), func.lower(NativeProject.name),
                           NativeProject.id)
    return [ScopeProject(pid, name, ptid, pname or '') for pid, name, ptid, pname in query.all()]


def _product_rows(product_ids, only_id=None) -> list:
    """The Products with ids in ``product_ids`` (None: every Product), one statement, by name."""
    if product_ids is not None and not product_ids:
        return []
    query = db.session.query(NativeProduct.id, NativeProduct.name)
    if product_ids is not None:
        query = query.filter(NativeProduct.id.in_(sorted(product_ids)))
    if only_id is not None:
        query = query.filter(NativeProduct.id == only_id)
    return [ScopeProduct(pid, name) for pid, name in
            query.order_by(func.lower(NativeProduct.name), NativeProduct.id).all()]


def _parent_products(projects) -> list:
    """The Products of ``projects``, from the rows already read (no statement), by name."""
    seen = {}
    for row in projects:
        if row.product_id is not None:
            seen.setdefault(row.product_id, ScopeProduct(row.product_id, row.product_name))
    return sorted(seen.values(), key=lambda row: (row.name.lower(), row.id))


def _environment_rows(offered_projects, project_id) -> list:
    """The Environments of ``project_id`` when that Project is offered, else none. One statement. Resolved through
    `NativeEnvironment.product_id`, the direct link every Environment has (never the legacy engagement chain)."""
    if project_id is None or project_id not in {row.id for row in offered_projects}:
        return []
    return [ScopeEnvironment(eid, name, pid) for eid, name, pid in
            db.session.query(NativeEnvironment.id, NativeEnvironment.name, NativeEnvironment.product_id)
            .filter(NativeEnvironment.product_id == project_id)
            .order_by(func.lower(NativeEnvironment.name), NativeEnvironment.id).all()]


def _build(action, kind, products, projects, environments, unrestricted, partial=()) -> ScopeOptions:
    products, projects, environments = tuple(products), tuple(projects), tuple(environments)
    partial = tuple(sorted(partial))
    whole = [row for row in products if row.id not in set(partial)]
    total = {'product': len(whole), 'project': len(projects),
             'environment': len(environments)}[kind]
    return ScopeOptions(action=action, kind=kind, products=products, projects=projects, environments=environments,
                        unrestricted=bool(unrestricted), total=total, partial_products=partial)


def options_from_rows(action: str, kind: str, *, projects=(), environments=(), project_id=None) -> ScopeOptions:
    """A set from rows a page already read (no statement), for a filter whose list is the page's own and narrower than
    any `options_for` class: Projects with an inventory, with an upload row, with a relocated-risk row. ``projects`` is
    ``(id, name)`` or ``(id, name, product_id, product_name)`` tuples (a Project without a Product is listed flat);
    ``environments`` is ``(id, name)`` pairs of the one Project ``project_id``, or ``(id, name, project_id)`` triples
    when they belong to several (the Scans list filter). The page's query is the authority for
    what it lists, and `tests/test_scope_pickers_option_sets.py` holds every row to ``options_for``; this only wraps
    them, in the picker's order, so the filter never offers what the page cannot show."""
    if action not in ACTIONS:
        raise ValueError(f'action must be one of {ACTIONS}, not {action!r}')
    _check_kind(kind)
    seen = {}
    for row in projects:
        pid, name = int(row[0]), row[1] or ''
        ptid = int(row[2]) if len(row) > 2 and row[2] is not None else None
        pname = (row[3] or '') if len(row) > 3 and ptid is not None else ''
        seen.setdefault(pid, ScopeProject(pid, name, ptid, pname))
    rows = sorted(seen.values(), key=lambda row: (row.product_name.lower(), row.name.lower(), row.id))
    envs = {}
    for row in environments:
        eid, name = row[0], row[1]
        owner = int(row[2]) if len(row) > 2 and row[2] is not None else project_id
        envs.setdefault(int(eid), ScopeEnvironment(int(eid), name or '', owner))
    env_rows = sorted(envs.values(), key=lambda row: (row.name.lower(), row.id))
    return _build(action, kind, _parent_products(rows), rows, env_rows, False)


def options_from_products(action: str, products) -> ScopeOptions:
    """A Product-kind set from rows a page already read (no statement): ``products`` is ``(id, name)`` pairs. For a
    filter whose list is narrower than any `options_for` class (the metrics pages list the Products of the Projects
    they count, out-of-development ones excluded) and that already holds those rows; the page is the authority for what
    it lists and the filter never widens it."""
    rows = sorted({int(pid): ScopeProduct(int(pid), name) for pid, name in products}.values(),
                  key=lambda row: (row.name.lower(), row.id))
    return _build(action, 'product', rows, (), (), False)


# -- the five action classes ---------------------------------------------------------------------------------------

def _view(user, kind, product_id, project_id):
    scope = access_service.granted_project_scope(user)        # None: every Project; [] : none
    projects = _project_rows(scope, product_id)
    environments = _environment_rows(projects, project_id) if kind == 'environment' else []
    return _build('view', kind, _parent_products(projects), projects, environments, scope is None)


def _all_environment_rows(product_id=None) -> list:
    """The Environments of every Project (``read`` only, where the Projects are every Project), one statement joined to
    the Project (no id list). Through `NativeEnvironment.product_id`, never the legacy engagement chain."""
    query = (db.session.query(NativeEnvironment.id, NativeEnvironment.name, NativeEnvironment.product_id)
             .join(NativeProject, NativeProject.id == NativeEnvironment.product_id))
    if product_id is not None:
        query = query.filter(NativeProject.prod_type_id == product_id)
    return [ScopeEnvironment(eid, name, pid) for eid, name, pid in
            query.order_by(func.lower(NativeEnvironment.name), NativeEnvironment.id).all()]


def _read(user, kind, product_id, project_id):
    if access_service.is_deactivated(user):
        return _empty('read', kind)
    projects = _project_rows(None, product_id)
    if kind != 'environment':
        environments = []
    elif project_id is None:
        environments = _all_environment_rows(product_id)    # the Scans list: the Environments of jobs anywhere
    else:
        environments = _environment_rows(projects, project_id)
    return _build('read', kind, _parent_products(projects), projects, environments, True)


def _manage(user, kind, level, product_id, project_id):
    level = level or MANAGE_DEFAULT_LEVEL
    _levels_from(level)                                         # validates
    scope = access_service.project_scope_at_level(user, level)  # None for admin and sec_admin
    projects = _project_rows(scope, product_id)
    if kind == 'product':
        if _is_staff(user):
            products, unrestricted_products = _product_rows(None, product_id), True
        else:
            allowed = _levels_from(level)
            ids = {pid for pid, held in access_service.get_user_portfolio_access_map(user).items()
                   if held in allowed}
            products, unrestricted_products = _product_rows(ids, product_id), False
        return _build('manage', kind, products, projects, [], unrestricted_products and scope is None)
    environments = _environment_rows(projects, project_id) if kind == 'environment' else []
    return _build('manage', kind, _parent_products(projects), projects, environments, scope is None)


def _assigned(user, kind, product_id, project_id):
    ids = set(access_service.request_project_access_map(user))   # {} for a manager or a deactivated account
    projects = _project_rows(ids, product_id)
    environments = _environment_rows(projects, project_id) if kind == 'environment' else []
    return _build('assigned', kind, _parent_products(projects), projects, environments, False)


def _upload(user, kind, product_id, project_id):
    if _is_staff(user):
        projects = _project_rows(None, product_id)
        products = _product_rows(None, product_id)
        environments = _environment_rows(projects, project_id) if kind == 'environment' else []
        return _build('upload', kind, products, projects, environments, True)
    ids = set(access_service.request_project_access_map(user))   # {} for a manager or a deactivated account
    projects = _project_rows(ids, product_id)
    environments = _environment_rows(projects, project_id) if kind == 'environment' else []
    return _build('upload', kind, _parent_products(projects), projects, environments, False)


#: The access level a report request asks for (RPT-01 K1): `scan_report_access.ACCESS_LEVEL`.
REPORT_LEVEL = 'owner'


def _report(user, kind, product_id, project_id, with_environments):
    scope = access_service.project_scope_at_level(user, REPORT_LEVEL)   # None: admin and sec_admin; [] : none
    if scope is not None and not scope:
        return _empty('report', kind)
    if kind == 'environment' and project_id is not None:
        # The report forms' second step: the Environments of the one Project in the address, when the person owns it.
        # One statement, and no Project or Product rows (the control narrows nothing).
        if scope is not None and project_id not in scope:
            return _empty('report', kind)
        return _build('report', kind, [], [], _environments_of([project_id]), scope is None)
    # One statement for the offered Projects and, for a person who owns only some, the Projects next to them in the same
    # Products: a Product is a whole target only when every Project in it is offered (a pack of a Product covers all).
    query = (db.session.query(NativeProject.id, NativeProject.name, NativeProject.prod_type_id, NativeProduct.name)
             .outerjoin(NativeProduct, NativeProduct.id == NativeProject.prod_type_id))
    offered_ids = None if scope is None else set(scope)
    if scope is not None:
        touched = db.session.query(NativeProject.prod_type_id).filter(NativeProject.id.in_(sorted(offered_ids)))
        query = query.filter(or_(NativeProject.id.in_(sorted(offered_ids)),
                                 NativeProject.prod_type_id.in_(touched.scalar_subquery())))
    if product_id is not None:
        query = query.filter(NativeProject.prod_type_id == product_id)
    query = query.order_by(func.lower(func.coalesce(NativeProduct.name, '')), func.lower(NativeProject.name),
                           NativeProject.id)
    rows = [ScopeProject(pid, name, ptid, pname or '') for pid, name, ptid, pname in query.all()]
    projects = [row for row in rows if offered_ids is None or row.id in offered_ids]
    products = _parent_products(projects)
    parents = {row.id for row in products}
    partial = {row.product_id for row in rows if offered_ids is not None and row.id not in offered_ids
               and row.product_id in parents}
    wants_environments = kind == 'environment' or with_environments
    environments = _environments_of([row.id for row in projects]) if wants_environments else []
    return _build('report', kind, products, projects, environments, scope is None, partial)


def _environments_of(project_ids) -> list:
    """The Environments of ``project_ids`` (their `product_id`, never the legacy engagement chain), one statement,
    by name."""
    if not project_ids:
        return []
    return [ScopeEnvironment(eid, name, pid) for eid, name, pid in
            db.session.query(NativeEnvironment.id, NativeEnvironment.name, NativeEnvironment.product_id)
            .filter(NativeEnvironment.product_id.in_(sorted(project_ids)))
            .order_by(func.lower(NativeEnvironment.name), NativeEnvironment.id).all()]


def scope_environments(options: ScopeOptions) -> dict:
    """The offered Environments by Project id (a dict of tuples), for the `scope` picker that draws them under their
    Project. Reads the rows the set already holds."""
    by_project: dict = {}
    for row in options.environments:
        by_project.setdefault(row.project_id, []).append(row)
    return {pid: tuple(rows) for pid, rows in by_project.items()}


def _grant(user, kind, product_id, project_id):
    project_ids, product_ids = access_service.team_grant_scope(user)   # None: every one
    projects = _project_rows(project_ids, product_id)
    products = _product_rows(product_ids, product_id)
    environments = _environment_rows(projects, project_id) if kind == 'environment' else []
    return _build('grant', kind, products, projects, environments, project_ids is None and product_ids is None)


def _token(user, kind, product_id, project_id):
    from services import self_service_token_service as tokens
    if tokens.is_staff(user):
        projects = _project_rows(None, product_id)
        products = _product_rows(None, product_id)
        unrestricted = True
    else:
        choices = [pid for pid, _name in tokens.project_choices(user)]
        product_choices = tokens.product_choices(user)
        projects = _project_rows(set(choices), product_id)
        products = [ScopeProduct(pid, name) for pid, name in product_choices
                    if product_id is None or pid == product_id]
        unrestricted = False
    environments = _environment_rows(projects, project_id) if kind == 'environment' else []
    return _build('token', kind, products, projects, environments, unrestricted)


def _scan(user, kind, level, product_id, project_id):
    from services import manual_scan_service as ms
    from services.project_policy_service import ProjectPolicyService

    levels = tuple(ms.SCAN_START_LEVELS) if level is None else _levels_from(level)
    if not set(levels) <= set(ms.SCAN_START_LEVELS):
        raise ValueError(f'a scan needs at least {ms.SCAN_START_LEVELS[0]!r}, not {level!r}')
    if is_read_only(user):
        return _empty('scan', kind)         # KC-03: a read-only role starts no scan, whatever the read map says
    unrestricted = reads_everything(user)
    access_map = None if unrestricted else access_service.get_user_project_access_map(user)
    if access_map is not None and not access_map:
        return _empty('scan', kind)

    address = NativeEnvironment.source_code_management_uri
    rows = (db.session.query(NativeEnvironment.id, NativeEnvironment.name, NativeEnvironment.product_id,
                             NativeEnvironment.project_id)
            .filter(NativeEnvironment.status == 'active', address.isnot(None), address != '')
            .order_by(func.lower(NativeEnvironment.name), NativeEnvironment.id).all())
    candidates = []                                             # (environment row, resolved project id)
    for row in rows:
        resolved = ms.environment_project_id(row)               # the one rule for "which Project is this in"
        if resolved is None or (project_id is not None and resolved != project_id):
            continue
        held = 'owner' if access_map is None else access_map.get(resolved)
        if held in levels:
            candidates.append((row, resolved))
    if not candidates:
        return _empty('scan', kind)

    projects_by_id = {project.id: project for project in
                      db.session.query(NativeProject).options(joinedload(NativeProject.product))
                      .filter(NativeProject.id.in_(sorted({pid for _row, pid in candidates}))).all()}
    excluded_types, included_projects = ProjectPolicyService.get_exclusion_settings()
    runnable = {}
    for pid, project in projects_by_id.items():
        verdict = ProjectPolicyService.evaluate_project(
            project, excluded_types=excluded_types, included_projects=included_projects)
        if verdict.is_excluded:
            continue
        if product_id is not None and project.prod_type_id != product_id:
            continue
        runnable[pid] = ScopeProject(pid, project.name, project.prod_type_id,
                                     project.product.name if project.product else '')
    projects = sorted(runnable.values(), key=lambda row: (row.product_name.lower(), row.name.lower(), row.id))
    environments = [ScopeEnvironment(row.id, row.name, pid) for row, pid in candidates if pid in runnable]
    environments.sort(key=lambda row: (runnable[row.project_id].product_name.lower(),
                                       runnable[row.project_id].name.lower(), row.name.lower(), row.id))
    return _build('scan', kind, _parent_products(projects), projects, environments, unrestricted)


def restrict_environments(options: ScopeOptions, environment_ids) -> ScopeOptions:
    """``options`` narrowed to the Environments in ``environment_ids`` (and the Projects and Products that still hold
    one), no statement. For a page that opens on one saved definition bound to one Environment: the control then offers
    that Environment alone, and the POST asks the same narrowed set. Never widens: an id the set did not hold is not
    added."""
    keep = {int(value) for value in environment_ids}
    environments = tuple(row for row in options.environments if row.id in keep)
    project_ids = {row.project_id for row in environments}
    projects = tuple(row for row in options.projects if row.id in project_ids)
    return _build(options.action, options.kind, _parent_products(projects), projects, environments,
                  options.unrestricted)


def _dast_schedulable_ids(user, product_id=None) -> set:
    """Ids of the Projects ``user`` may schedule a DAST definition in: a live, turned-on definition of a
    definition-only scanner (ZAP), a maintainer or owner level, the Project not excluded by policy. A read-only role has
    none. The definition needs no SCM Environment (DAST-20-C), so these Projects join the repository ones."""
    from models.manual_scan import ScanDefinition
    from services import scan_definition_service as definitions
    from services.project_policy_service import ProjectPolicyService

    if is_read_only(user):
        return set()
    ids = {row[0] for row in db.session.query(ScanDefinition.project_id).filter(
        ScanDefinition.scanner.in_(definitions.DEFINITION_ONLY_SCANNERS), ScanDefinition.deleted_at.is_(None),
        ScanDefinition.enabled.is_(True), ScanDefinition.project_id.isnot(None)).distinct().all()}
    if not ids:
        return set()
    if not reads_everything(user):
        held = access_service.get_user_project_access_map(user)
        ids = {pid for pid in ids if held.get(pid) in ('maintainer', 'owner')}
        if not ids:
            return set()
    query = (db.session.query(NativeProject).options(joinedload(NativeProject.product))
             .filter(NativeProject.id.in_(sorted(ids))))
    if product_id is not None:
        query = query.filter(NativeProject.prod_type_id == product_id)
    excluded_types, included_projects = ProjectPolicyService.get_exclusion_settings()
    return {project.id for project in query.all()
            if not ProjectPolicyService.evaluate_project(
                project, excluded_types=excluded_types, included_projects=included_projects).is_excluded}


def _schedule(user, kind, product_id, project_id):
    if kind != 'project' or project_id is not None:
        raise ValueError("the 'schedule' action offers Projects only (kind='project', no project_id)")
    repository = _scan(user, 'project', 'maintainer', product_id, None)
    extra = _dast_schedulable_ids(user, product_id) - repository.ids('project')
    projects = list(repository.projects)
    if extra:
        projects += _project_rows(extra)
        projects.sort(key=lambda row: (row.product_name.lower(), row.name.lower(), row.id))
    return _build('schedule', 'project', _parent_products(projects), projects, [], repository.unrestricted)


def options_for(user, action: str, *, product_id: Optional[int] = None, project_id: Optional[int] = None,
                kind: str = 'project', level: Optional[str] = None,
                with_environments: bool = False) -> ScopeOptions:
    """The Products, Projects and Environments ``user`` may pick for ``action``.

    ``kind`` is the picker's own kind (it sets ``total`` and, for ``environment``, loads the Environments of
    ``project_id``). ``product_id`` narrows the Projects (and, where Products are targets, the Products) to one
    Product, the way a Product control in front of a Project control does. ``level`` is the minimum access level, for
    ``scan`` (a schedule passes ``'maintainer'``) and ``manage`` (default ``'maintainer'``) only. ``with_environments``
    (``report`` only) also loads the Environments of every offered Project, for the evidence pack's tree; a
    ``kind='environment'`` ``report`` set without a ``project_id`` is that same tree's Environments.

    An unauthenticated or deactivated person gets an empty set; so does a manager for every write class.
    """
    if action not in ACTIONS:
        raise ValueError(f'action must be one of {ACTIONS}, not {action!r}')
    _check_kind(kind)
    if level is not None and action not in ('scan', 'manage'):
        raise ValueError("level applies to the 'scan' and 'manage' actions only")
    if with_environments and action != 'report':
        raise ValueError("with_environments applies to the 'report' action only")
    if kind == 'environment' and project_id is None and action not in ('scan', 'read', 'report'):
        raise ValueError("kind='environment' needs a project_id (the Environments of one Project)")
    if not _authenticated(user):
        return _empty(action, kind)
    if action == 'view':
        return _view(user, kind, product_id, project_id)
    if action == 'assigned':
        return _assigned(user, kind, product_id, project_id)
    if action == 'read':
        return _read(user, kind, product_id, project_id)
    if action == 'upload':
        return _upload(user, kind, product_id, project_id)
    if action == 'scan':
        return _scan(user, kind, level, product_id, project_id)
    if action == 'report':
        return _report(user, kind, product_id, project_id, with_environments)
    if action == 'schedule':
        return _schedule(user, kind, product_id, project_id)
    if action == 'manage':
        return _manage(user, kind, level, product_id, project_id)
    if action == 'grant':
        return _grant(user, kind, product_id, project_id)
    return _token(user, kind, product_id, project_id)


# -- the registry of pickers ---------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ScopePicker:
    """One Product / Project / Environment control and the decision behind it.

    ``key`` names the control in `tests/test_scope_pickers_option_sets.py`, which holds, per key, how to read the
    rendered ids and which existing decision the POST asks; a picker registered without them fails that test.
    ``reference`` marks a control that already offers exactly what its write accepts (the plan's section 1 names
    them), registered so the standard is held against something real; the others join as their part ships.
    """

    key: str
    page: str                       # the template that draws it
    endpoint: str                   # the Flask endpoint of the page, or of the route the page is read from
    action: str
    kind: str
    field: str                      # the posted field name
    reference: bool = False
    note: str = ''
    params: tuple = ()              # extra keyword arguments of `options_for`, as (name, value) pairs


SCOPE_PICKERS: tuple = (
    ScopePicker('teams-grant-project', 'templates/teams/detail.html', 'teams.team_detail', 'grant', 'project',
                'product_id', reference=True, note='A1: Grant Project; the POST asks may_grant_team_access'),
    ScopePicker('teams-grant-product', 'templates/teams/detail.html', 'teams.team_detail', 'grant', 'product',
                'product_type_id', reference=True, note='A1: Grant Product; the POST asks may_grant_team_access'),
    ScopePicker('my-tokens-project', 'templates/partials/my_tokens.html', 'profile.index', 'token', 'project',
                'target', reference=True, note='A3: Project options "project:<id>"; the POST asks check_target'),
    ScopePicker('my-tokens-product', 'templates/partials/my_tokens.html', 'profile.index', 'token', 'product',
                'target', reference=True, note='A3: Product options "portfolio:<id>"; the POST asks check_target'),
    ScopePicker('notification-project', 'templates/partials/profile_notifications.html', 'profile.index', 'view',
                'project', 'project_id',
                note='NOTIF-01: my e-mail setting for a Project; set_project answers 404 outside granted_project_scope'),
    ScopePicker('workbench-findings-project', 'templates/partials/workbench.html', 'dashboard.all_findings', 'view',
                'project', 'product_id',
                note='F1: Findings; read_finding_filters refuses a Project the person holds no grant on'),
    ScopePicker('workbench-triage-project', 'templates/partials/workbench.html', 'dashboard.triage_queue', 'manage',
                'project', 'product_id', params=(('level', 'maintainer'),),
                note='F1: Triage lists the Projects the person maintains or owns (workbench_filters intersects)'),
    ScopePicker('workbench-my-queue-project', 'templates/partials/workbench.html', 'dashboard.my_queue', 'assigned',
                'project', 'product_id',
                note='F1: My queue lists the Projects the person is assigned to (workbench_filters intersects)'),
    ScopePicker('run-scan-environment', 'templates/manual_scans/run_scan.html', 'manual_scans.run_scan_form',
                'scan', 'environment', 'environment_id', reference=True,
                note='A12: target mode over options_for(user, scan); the GET and the POST re-check the level, a '
                     'read-only role and the exclusion policy'),
    # P5: the scanning pickers. A13's POST asks require_offered over the same set; A14's POST is the service's own check.
    ScopePicker('schedules-project', 'templates/manual_scans/schedules.html', 'manual_scans.schedules', 'schedule',
                'project', 'project_id',
                note='A13: the Projects with a repository Environment at maintainer level or a live ZAP definition; the '
                     'POST asks require_offered (403 outside the set, 404 unknown) before anything is written'),
    ScopePicker('scan-definition-environment', 'templates/scan_definitions/form.html', 'scan_definitions.new_definition',
                'manage', 'environment', 'environment_id', params=(('level', 'maintainer'),),
                note='A14: the Project\'s Environments (a maintainer of the Project); the service refuses an '
                     'Environment that is not the Project\'s'),
    # P9 (F9, with P5): the Scans list Environment filter.
    ScopePicker('scans-list-environment', 'templates/manual_scans/list.html', 'manual_scans.list_jobs', 'read',
                'environment', 'environment_id', params=(('project_id', None),),
                note='F9: the Environments of the jobs the person may see (a subset of every Environment, read by '
                     'any signed-in account); the job query is already scoped'),
    # P2: the admin pages. Staff only (the pages are closed to everyone else), so the set is every row.
    ScopePicker('api-tokens-product', 'templates/config/api_tokens.html', 'config.api_tokens', 'token', 'product',
                'portfolio_ids', note='A2: scope mode; the POST checks the id exists, then require_offered'),
    ScopePicker('api-tokens-project', 'templates/config/api_tokens.html', 'config.api_tokens', 'token', 'project',
                'project_ids', note='A2: scope mode; the POST checks the id exists, then require_offered'),
    ScopePicker('registry-login-product', 'templates/config/partials/package_registry_fields.html',
                'config.package_registries', 'token', 'product', 'binding_product',
                note='A9: scope mode; stage_registry_bindings checks the id exists, then require_offered'),
    ScopePicker('registry-login-project', 'templates/config/partials/package_registry_fields.html',
                'config.package_registries', 'token', 'project', 'binding_project',
                note='A9: scope mode; stage_registry_bindings checks the id exists, then require_offered'),
    # P3: the prioritization engine assignment; the radio decides which of the two lists the POST reads.
    ScopePicker('engine-product', 'templates/config/edit_prioritization_engine.html',
                'config.edit_prioritization_engine', 'manage', 'product', 'products',
                note='A5: scope mode, Products only; the POST asks require_offered (404 for an unknown id)'),
    ScopePicker('engine-project', 'templates/config/edit_prioritization_engine.html',
                'config.edit_prioritization_engine', 'manage', 'project', 'projects',
                note='A5: scope mode, Projects only; the POST asks require_offered (404 for an unknown id)'),
    # P9: the read-only filters. The page's own list is the authority (a foreign id lists nothing, an unreadable
    # Project is a 404); the set is the grant family (`view`), or for a Project's own pages every Project (`read`).
    ScopePicker('ra-list-project', 'templates/partials/fpra_scope_filter.html', 'projects.risk_acceptances_list',
                'view', 'project', 'product_id',
                note='F3: Risk acceptances; resolve_list_scope answers 404 for a Project outside granted_project_scope'),
    ScopePicker('ra-list-product', 'templates/partials/fpra_scope_filter.html', 'projects.risk_acceptances_list',
                'view', 'product', 'product_type_id',
                note='F3: the Products that hold a readable Project; the list filters by their readable Projects'),
    ScopePicker('fp-list-project', 'templates/partials/fpra_scope_filter.html', 'projects.false_positives_list',
                'view', 'project', 'product_id',
                note='F3: False positives; the same resolve_list_scope'),
    ScopePicker('fp-list-product', 'templates/partials/fpra_scope_filter.html', 'projects.false_positives_list',
                'view', 'product', 'product_type_id',
                note='F3: the Products that hold a readable Project; the list filters by their readable Projects'),
    ScopePicker('components-overview-project', 'templates/components/search.html', 'components.component_search',
                'view', 'project', 'product_id',
                note='F5: the Projects with an inventory (a subset of the set); the service applies the scope'),
    ScopePicker('components-overview-product', 'templates/components/search.html', 'components.component_search',
                'view', 'product', 'product_type_id',
                note='F5: the Products of those Projects (a subset of the set)'),
    ScopePicker('project-components-environment', 'templates/components/project.html',
                'components.project_components', 'read', 'environment', 'environment_id',
                note='F6: the Project in the URL (require_product_access viewer); _environment_in_project re-checks'),
    ScopePicker('upgrade-plan-environment', 'templates/upgrade_plan/project.html',
                'upgrade_plan.project_upgrade_plan', 'read', 'environment', 'environment_id',
                note='F6: the same rule'),
    ScopePicker('licences-environment', 'templates/oss_licence_policy/project.html',
                'oss_licence_policy.project_licences', 'read', 'environment', 'environment_id',
                note='F6: the same rule'),
    ScopePicker('upload-health-project-environment', 'templates/ci_upload_health/project.html',
                'ci_upload_health.project_uploads', 'read', 'environment', 'environment_id',
                note='F6: the same rule'),
    ScopePicker('upload-health-project', 'templates/ci_upload_health/index.html', 'ci_upload_health.uploads',
                'view', 'project', 'product_id',
                note='F7: the Projects with an upload row (a subset); the rows are already scoped'),
    ScopePicker('relocated-risk-project', 'templates/advisory/relocated_risk.html', 'relocated_risk.index',
                'view', 'project', 'product_id',
                note='F8: the Projects with a row (a subset); a Project outside the scope lists nothing'),
    # Follow-up 1: the metrics bar (Posture, Flow and Operations share the partial; Posture is the page the harness opens).
    ScopePicker('metrics-project', 'templates/partials/metrics_filters.html', 'dashboard.metrics_posture',
                'view', 'project', 'product_id',
                note='F2: the Projects the metrics pages count (a subset: out-of-development ones are left out); '
                     'resolve_metrics_scope answers 404 for a Project outside the person\'s grants'),
    ScopePicker('metrics-environment', 'templates/partials/metrics_filters.html', 'dashboard.metrics_posture',
                'read', 'environment', 'environment_id',
                note='F2: the Environments of the chosen Project, once one is chosen; resolve_metrics_scope answers 404 '
                     'for an Environment that is not that Project\'s'),
    # P10: the action pickers. Staff pages offer every row (`manage`); the wizard, the onboarding CI step and the New
    # finding form have a rule of their own, named in the note.
    ScopePicker('issue-rule-project', 'templates/issue_rules/_fields.html', 'issue_rules.new_rule', 'manage',
                'project', 'scope_project',
                note='A4: staff only; the POST asks require_offered (404 unknown, 403 outside) before the engine'),
    ScopePicker('issue-rule-product', 'templates/issue_rules/_fields.html', 'issue_rules.new_rule', 'manage',
                'product', 'scope_portfolio', note='A4: the Product scope, the same check'),
    ScopePicker('create-project-product', 'templates/config/products.html', 'config.config_products', 'manage',
                'product', 'prod_type_id',
                note='A6: Create Project; "No Product" and "New Product…" are the page\'s own values, any other id '
                     'is asked of require_offered'),
    ScopePicker('discovery-product', 'templates/config/partials/discovery_product_select.html',
                'config.discover_projects', 'manage', 'product', 'portfolio_<repository id>',
                note='A7: one control per review row; "New product…" is the page\'s own value, the import POST asks '
                     'require_offered for every other id of a row that is not left out'),
    ScopePicker('registry-route-project', 'templates/config/partials/package_registry_route_fields.html',
                'config.package_registries', 'manage', 'project', 'project_id',
                note='A8: "Global" is the empty value, any other id is asked of require_offered'),
    ScopePicker('ci-wizard-product', 'templates/integration/_location_fields.html', 'integration.wizard', 'upload',
                'product', 'product_id',
                note='A10: only the Product is a picker (the Project and Environment are names); the token POST asks '
                     'require_offered for a posted id, build() ends in _visible_product'),
    ScopePicker('onboarding-product', 'templates/onboarding/step_product.html', 'onboarding.product', 'manage',
                'product', 'product_id', note='A11 step 1: "New product…" is the step\'s own value, the POST asks '
                                              'require_offered for any other id'),
    ScopePicker('onboarding-ci-environment', 'templates/onboarding/step_ci.html', 'onboarding.ci', 'manage',
                'environment', 'environment_id',
                note='A11 step 5: the Project\'s Environments with a repository address (a subset); the Done POST '
                     'asks require_offered over those rows'),
    ScopePicker('dast-route-target-project', 'templates/dast_routing/rule_form.html', 'dast_routing.new_rule', 'manage',
                'project', 'target_project_id',
                note='A18: the Projects of the rule\'s Product the person may manage; _save asks require_offered '
                     '(403 for another Product\'s Project, 404 unknown) before validate_route'),
    ScopePicker('new-finding-environment', 'templates/new_finding.html', 'projects.new_finding', 'manage',
                'environment', 'environment_id', params=(('level', 'developer'),),
                note='A19: the Project in the URL (developer); the POST asks require_offered, then the Project check'),
    # P7: the report pages. `report` is the owner rule of RPT-01 K1 (and the pack rule of AUD-01): an Environment form is
    # the Project owner's (the decorator already asked it of the Project in the address), the list pages are open to
    # everyone and show an empty set to a person who owns nothing.
    ScopePicker('issues-project', 'templates/reports/issues.html', 'reports.issues', 'view', 'project', 'project_id',
                note='F4: the page lists the grant family (granted_project_scope); a foreign id lists nothing'),
    ScopePicker('issues-product', 'templates/reports/issues.html', 'reports.issues', 'view', 'product',
                'product_type_id', note='F4: the Products of those Projects (a control that narrows the Project list)'),
    ScopePicker('scan-report-environment', 'templates/reports/scan_new.html', 'reports.scan_report_new', 'report',
                'environment', 'environment_id',
                note='A15: the Project in the address (owner); _project_environment_or_404 then require_offered'),
    ScopePicker('scan-delta-environment', 'templates/reports/scan_delta_new.html', 'reports.scan_report_delta_new',
                'report', 'environment', 'environment_id', note='A15: the same rule for a comparison'),
    ScopePicker('scan-schedule-environment', 'templates/reports/scan_schedule_form.html',
                'reports.scan_report_schedule_new', 'report', 'environment', 'environment_id',
                note='A15: the same rule for a schedule'),
    ScopePicker('report-schedules-project', 'templates/reports/scan_schedules.html', 'reports.scan_report_schedules',
                'report', 'project', 'project_id',
                note='A16: the Projects the person owns; scan_report_schedule_start asks require_offered, then the next step asks require_product_access(owner)'),
    ScopePicker('evidence-pack-product', 'templates/reports/scan_evidence_pack_new.html',
                'reports.scan_evidence_pack_new', 'report', 'product', 'product_type_id',
                note='A17: a Product only when every Project in it is owned; the POST asks require_offered'),
    ScopePicker('evidence-pack-project', 'templates/reports/scan_evidence_pack_new.html',
                'reports.scan_evidence_pack_new', 'report', 'project', 'project_id',
                note='A17: the Projects the person owns; the POST asks require_offered'),
    ScopePicker('evidence-pack-environment', 'templates/reports/scan_evidence_pack_new.html',
                'reports.scan_evidence_pack_new', 'report', 'environment', 'environment_id',
                params=(('project_id', None),),
                note='A17: the Environments of every Project the person owns; the POST asks require_offered'),
    # Follow-up 3: Retroactive actions (Inventory Watch). Staff only (`security_config_required`); one scope control draws
    # the Projects and, under them, the Environments, so there are two entries. The set is the `report` class
    # (admin and sec_admin: every row) narrowed to what holds a current component list.
    ScopePicker('retro-project', 'templates/config/retroactive_actions.html', 'config_retro.index', 'report',
                'project', 'project_ids',
                note='Inventory Watch scope: staff only; the Projects that hold a current component list (a subset); '
                     'the preview POST asks require_offered over that set (404 unknown, 403 outside) before a run is '
                     'written'),
    ScopePicker('retro-environment', 'templates/config/retroactive_actions.html', 'config_retro.index', 'report',
                'environment', 'environment_ids', params=(('project_id', None),),
                note='Inventory Watch scope: the Environments that hold a current component list (a subset); the same '
                     'check'),
    # Follow-ups of P11: the scan move (DAST-07) and the Edit Project modal.
    ScopePicker('scan-move-project', 'templates/dast_routing/scan_move.html', 'dast_routing.scan_move', 'manage',
                'project', 'target_project_id',
                note='DAST-07: the Product\'s other Projects the person may manage (options_for manage in the source\'s '
                     'Product, without the source); scan_move_submit asks require_offered, then the same-Product rule'),
    ScopePicker('scan-move-environment', 'templates/dast_routing/scan_move.html', 'dast_routing.scan_move', 'manage',
                'environment', 'environment_id',
                note='DAST-07: the chosen target Project\'s Environments ("same name as now" is the empty value); '
                     'scan_move_submit asks require_offered over them'),
    # Follow-up 2: the DAST Sources card's "Read from a Project's repository".
    ScopePicker('dast-repo-project', 'templates/dast_routing/_suggestions.html', 'dast_routing.index', 'manage',
                'project', 'project_id',
                note='DAST-04: the Product\'s Projects with a repository address (a subset of options_for manage in '
                     'the Product; the rows the page read); fetch_source asks require_offered over them (404 unknown '
                     'or malformed, 403 outside), then refuses a Project whose repository cannot be read, with its '
                     'reason'),
    ScopePicker('edit-project-product', 'templates/config/products.html', 'config.config_products', 'manage',
                'product', 'prod_type_id', params=(('level', 'owner'),),
                note='Edit Project modal: every Product for staff, else the Products the person owns (the target '
                     'rule of _project_move_refusal); a Project the person may not move gets a read-only Product '
                     'instead; the POST asks require_offered for a changed Product, after the move check'),
)
