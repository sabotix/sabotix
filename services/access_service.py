from models import db
from models.native import (
    NativeProduct, NativeProject, NativeEngagement,
    NativeProductMember, NativeProductTeam,
    NativeProjectMember, NativeProjectTeam,
    NativeTeamMember
)

from utils.roles import DEACTIVATED, is_read_only, reads_everything

ACCESS_LEVELS = ['viewer', 'developer', 'maintainer', 'owner']

# NativeTeamMember.role: the values the team routes accept (the member form offers these two).
TEAM_ROLES = ('member', 'owner')

# KC-03 (plan §2.5): a read-only role's grants count for nothing. A manager reads every Project at the baseline
# 'viewer' level whatever their memberships, team or portfolio grants say; the grant rows are kept (a person moved back
# to another role gets them again). Every resolver below answers from the role before it reads a grant.
READ_ONLY_LEVEL = 'viewer'


# ACCESS-S3: a deactivated account holds nothing. `load_user` (app.py) already makes the next request of a signed-in
# deactivated person anonymous; this is the second line, for a caller that holds a User row (a job, a report, an
# approver check) and for the moment between the role change and that request. Every resolver below answers "no
# level" / empty before it reads a grant, and before the admin and read-only shortcuts. The grant rows are kept (a
# person who is activated again gets them back).
def _is_deactivated(user):
    return getattr(user, 'role', None) == DEACTIVATED


def is_deactivated(user):
    """True for a deactivated account: the public name of the check every recipient builder uses (ACCESS-R2)."""
    return _is_deactivated(user)


def _rank(level):
    return ACCESS_LEVELS.index(level) if level in ACCESS_LEVELS else -1


def _max_level(candidates):
    return max(candidates, key=_rank) if candidates else None


def _team_ids_for_user(user_id):
    return [m.team_id for m in db.session.query(NativeTeamMember.team_id).filter_by(user_id=user_id).all()]


def _product_id_for(project_id):
    row = db.session.query(NativeProject.prod_type_id).filter_by(id=project_id).first()
    return row[0] if row else None


def _project_and_product_candidates(user_id, project_id, product_id, team_ids):
    """Collects all project-level + product-portfolio-level (direct+team) candidate access levels."""
    candidates = []
    proj_direct = db.session.query(NativeProjectMember).filter_by(product_id=project_id, user_id=user_id).first()
    if proj_direct:
        candidates.append(proj_direct.access_level)
    if team_ids:
        for pt in db.session.query(NativeProjectTeam).filter(
            NativeProjectTeam.product_id == project_id, NativeProjectTeam.team_id.in_(team_ids)
        ).all():
            candidates.append(pt.access_level)
    if product_id:
        prod_direct = db.session.query(NativeProductMember).filter_by(
            product_type_id=product_id, user_id=user_id).first()
        if prod_direct:
            candidates.append(prod_direct.access_level)
        if team_ids:
            for ptt in db.session.query(NativeProductTeam).filter(
                NativeProductTeam.product_type_id == product_id, NativeProductTeam.team_id.in_(team_ids)
            ).all():
                candidates.append(ptt.access_level)
    return candidates


# Backward compatibility helper alias
_product_and_product_type_candidates = _project_and_product_candidates
_product_type_id_for = _product_id_for


def get_product_access_level(user, product_id):
    """Resolves effective access level for a user on a specific product portfolio (NativeProduct, table n_product_type)."""
    if not user or not user.is_authenticated:
        return None
    if _is_deactivated(user):
        return None
    if user.role == 'admin':
        return 'owner'
    if is_read_only(user):
        return READ_ONLY_LEVEL
    candidates = []
    direct = db.session.query(NativeProductMember).filter_by(
        product_type_id=product_id, user_id=user.id).first()
    if direct:
        candidates.append(direct.access_level)
    team_ids = _team_ids_for_user(user.id)
    if team_ids:
        for t in db.session.query(NativeProductTeam).filter(
            NativeProductTeam.product_type_id == product_id, NativeProductTeam.team_id.in_(team_ids)
        ).all():
            candidates.append(t.access_level)
    if not candidates:
        return 'viewer'
    return _max_level(candidates)


# Backward compatibility alias
get_product_type_access_level = get_product_access_level


def get_project_access_level(user, project_id, access_map=None):
    """Resolves effective access level for a user on a specific project (NativeProject, table n_product).
    Resolution order (highest wins across all candidate grants):
      1. Global admin → owner
      2. Project-level direct membership (n_product_member / NativeProjectMember)
      3. Team membership → project team access (n_product_team / NativeProjectTeam via n_team_member)
      4. Product Portfolio-level direct membership (n_product_type_member / NativeProductMember)
      5. Team membership → product portfolio team access (n_product_type_team / NativeProductTeam via n_team_member)
      6. Any authenticated user with no explicit grant → viewer (read-only baseline)
    """
    if access_map is not None:
        return access_map.get(project_id)

    if not user or not user.is_authenticated:
        return None

    if _is_deactivated(user):
        return None

    if user.role == 'admin':
        return 'owner'

    if is_read_only(user):
        return READ_ONLY_LEVEL

    product_id = _product_id_for(project_id)
    team_ids = _team_ids_for_user(user.id)
    candidates = _project_and_product_candidates(user.id, project_id, product_id, team_ids)

    if not candidates:
        return 'viewer'

    return _max_level(candidates)


# Backward compatibility alias for legacy callers expecting get_product_access_level for project_id
def _legacy_product_or_project_access_level(user, id_val, access_map=None):
    return get_project_access_level(user, id_val, access_map=access_map)


def get_all_project_access_levels(user):
    """
    Bulk-resolves effective access level for a user across ALL projects in ~5-6 queries total.
    Returns dict mapping project_id -> access_level string ('viewer'|'developer'|'maintainer'|'owner').
    """
    if not user or not user.is_authenticated:
        return {}
    if _is_deactivated(user):
        return {}

    rows = db.session.query(NativeProject.id, NativeProject.prod_type_id).all()
    all_project_ids = [r[0] for r in rows]

    if user.role == 'admin':
        return {pid: 'owner' for pid in all_project_ids}
    if is_read_only(user):
        return {pid: READ_ONLY_LEVEL for pid in all_project_ids}

    from collections import defaultdict
    projects_by_product = defaultdict(list)
    for pid, ptid in rows:
        projects_by_product[ptid].append(pid)

    candidates_by_proj = {pid: [] for pid in all_project_ids}

    for m in db.session.query(NativeProjectMember).filter_by(user_id=user.id).all():
        if m.product_id in candidates_by_proj:
            candidates_by_proj[m.product_id].append(m.access_level)

    for m in db.session.query(NativeProductMember).filter_by(user_id=user.id).all():
        for pid in projects_by_product.get(m.product_type_id, []):
            candidates_by_proj[pid].append(m.access_level)

    team_ids = _team_ids_for_user(user.id)
    if team_ids:
        for pt in db.session.query(NativeProjectTeam).filter(NativeProjectTeam.team_id.in_(team_ids)).all():
            if pt.product_id in candidates_by_proj:
                candidates_by_proj[pt.product_id].append(pt.access_level)
        for ptt in db.session.query(NativeProductTeam).filter(NativeProductTeam.team_id.in_(team_ids)).all():
            for pid in projects_by_product.get(ptt.product_type_id, []):
                candidates_by_proj[pid].append(ptt.access_level)

    result = {}
    for pid, candidates in candidates_by_proj.items():
        result[pid] = _max_level(candidates) if candidates else 'viewer'

    return result


# Backward compatibility alias
get_all_product_access_levels = get_all_project_access_levels


def get_user_project_access_map(user):
    """Bulk-resolves a user's ACTUAL, granted access across all projects --
    unlike get_all_project_access_levels() above, this has NO admin bypass
    and NO baseline-viewer fallback for projects with zero grants. Answers
    "what does this user really have access to" (direct project grant, a
    team with project-level access, a direct portfolio grant,
    or a team with portfolio-level access -- portfolio grants cascade to
    every project under that portfolio), not "can this user see this
    project". Returns {project_id: access_level}, omitting any project with
    no candidate grant at all.

    This is the shared primitive behind "is this project actually mine":
    routes/dashboard.py's _get_user_assigned_product_ids() and
    inject_global_vars(), and the Developer Profiles / Leaderboard pages
    (routes/developer.py, routes/performance.py).
    """
    if not user or not getattr(user, 'is_authenticated', True):
        return {}
    if _is_deactivated(user):
        return {}
    if is_read_only(user):
        # KC-03: no grant counts, so a manager holds none ("is this project actually mine" is always no).
        return {}

    # One statement (MCON-07 step 6): the four grant sources are the branches of one UNION ALL, each joined to the
    # project it reaches (a portfolio grant reaches every project of the portfolio, a team grant reaches through the
    # user's team memberships). It read the project list, the two direct grants, the team ids and the two team grants
    # one by one: four to six SELECTs on every page, for the sidebar badge alone. The branches are read in the order
    # the loops ran, so a tie between candidates resolves as before.
    from sqlalchemy import literal
    from sqlalchemy.orm import aliased
    user_id = user.id
    member_team = aliased(NativeTeamMember)
    branches = [
        db.session.query(literal(0).label('source'), NativeProjectMember.product_id.label('project_id'),
                         NativeProjectMember.access_level.label('access_level'))
        .join(NativeProject, NativeProject.id == NativeProjectMember.product_id)
        .filter(NativeProjectMember.user_id == user_id),
        db.session.query(literal(1), NativeProject.id, NativeProductMember.access_level)
        .select_from(NativeProductMember)
        .join(NativeProject, NativeProject.prod_type_id == NativeProductMember.product_type_id)
        .filter(NativeProductMember.user_id == user_id),
        db.session.query(literal(2), NativeProjectTeam.product_id, NativeProjectTeam.access_level)
        .join(member_team, member_team.team_id == NativeProjectTeam.team_id)
        .join(NativeProject, NativeProject.id == NativeProjectTeam.product_id)
        .filter(member_team.user_id == user_id),
        db.session.query(literal(3), NativeProject.id, NativeProductTeam.access_level)
        .select_from(NativeProductTeam)
        .join(member_team, member_team.team_id == NativeProductTeam.team_id)
        .join(NativeProject, NativeProject.prod_type_id == NativeProductTeam.product_type_id)
        .filter(member_team.user_id == user_id),
    ]
    grants = branches[0].union_all(*branches[1:]).subquery('grants')
    rows = (db.session.query(grants.c.project_id, grants.c.access_level)
            .order_by(grants.c.source).all())

    candidates_by_proj = {}
    for pid, level in rows:
        candidates_by_proj.setdefault(pid, []).append(level)

    return {
        pid: _max_level(candidates)
        for pid, candidates in sorted(candidates_by_proj.items())
        if candidates
    }


# -- one access map per request, for the pages that opt in (MCON-07) -------------------------------------------------
#
# A metrics page resolves the signed-in user's access map for its scope, and the sidebar badge (`my_queue_count`, in
# the context processor) resolved the same map again: six identical SELECTs per page. A page that wants the map kept
# calls `remember_project_access_map()`; `request_project_access_map()` then answers from it for the same user for
# the rest of that request. Nothing is kept unless a page asks, so every other page reads the map as before. A flush
# that touches a grant (member, team, team member) or a project drops the kept map, as the settings memo does for
# `system_setting`.
#
# The map is kept on the request object, not on `g` (PERF-03): `g` belongs to the app context, which an outer context
# (a test, a CLI command) keeps alive across requests, so a map kept on it answered the next request too, even after a
# grant written outside any request (whose flush the listener below cannot see). The workbench keeps it as well.
_ACCESS_MAP_ATTR = '_project_access_map_memo'


def _access_map_store():
    """The current request's attribute dict, or None outside a request."""
    from flask import has_request_context, request
    if not has_request_context():
        return None
    return request._get_current_object().__dict__


def remember_project_access_map(user):
    """`get_user_project_access_map(user)`, kept for the rest of the request (see above)."""
    access_map = get_user_project_access_map(user)
    store = _access_map_store()
    if store is not None:
        store[_ACCESS_MAP_ATTR] = (getattr(user, 'id', None), dict(access_map))
    return access_map


def request_project_access_map(user):
    """The map a page kept in this request for this user, else `get_user_project_access_map(user)` (not kept)."""
    store = _access_map_store()
    kept = store.get(_ACCESS_MAP_ATTR) if store is not None else None
    if kept is not None and kept[0] is not None and kept[0] == getattr(user, 'id', None):
        return dict(kept[1])
    return get_user_project_access_map(user)


def _forget_access_map_on_flush(session, flush_context):
    from itertools import chain
    store = _access_map_store()
    if store is None or store.get(_ACCESS_MAP_ATTR) is None:
        return
    grant_models = (NativeProject, NativeProjectMember, NativeProductMember, NativeProjectTeam, NativeProductTeam,
                    NativeTeamMember)
    if any(isinstance(obj, grant_models) for obj in chain(session.new, session.dirty, session.deleted)):
        store.pop(_ACCESS_MAP_ATTR, None)


from sqlalchemy import event as _event
from sqlalchemy.orm import Session as _Session
_event.listen(_Session, 'after_flush', _forget_access_map_on_flush)


def has_explicit_project_access(user, project_id, required_level='viewer'):
    """Return whether ``user`` has an explicit grant at ``required_level``.

    ``get_project_access_level`` deliberately gives every authenticated user
    baseline ``viewer`` access because the HTML findings catalogue is shared
    globally.  Sensitive machine-readable exports and configuration surfaces
    must not interpret that baseline as project membership, so they use this
    helper instead.
    """
    if not user or not getattr(user, 'is_authenticated', False):
        return False
    if getattr(user, 'role', None) in ('admin', 'sec_admin'):
        return True
    required_rank = _rank(required_level)
    actual_level = get_user_project_access_map(user).get(project_id)
    return required_rank >= 0 and _rank(actual_level) >= required_rank


def granted_project_scope(user):
    """The projects a page of other people's data may show `user`: None for admin and sec_admin (no restriction),
    otherwise the ids of the projects the user holds an explicit grant on, in id order, possibly empty.

    An empty list means "sees nothing" and None means "sees everything"; a caller must never collapse the two
    (the workbench scopes). The baseline viewer access `get_all_project_access_levels` gives every
    signed-in user is not a grant here, for the reason `has_explicit_project_access` gives: a page that lists other
    projects' findings across the installation is not the shared catalogue. First used by `/reports/issues`
    (INTG-01, H2).
    """
    if not user or not getattr(user, 'is_authenticated', False):
        return []
    # KC-03: a manager reads every project too (utils/roles.READ_ALL_ROLES).
    if reads_everything(user):
        return None
    return sorted(request_project_access_map(user).keys())


def project_scope_at_level(user, required_level):
    """`granted_project_scope` narrowed to the projects where `user`'s grant is at least `required_level`: None for
    admin and sec_admin (no restriction), otherwise a sorted, possibly empty list. `[]` means "sees nothing", never
    "no restriction".

    The grants are the same four sources, and the highest wins, as in `get_project_access_level`, so this list and
    `require_product_access(required_level, ...)` agree on every project. First used by the scan reports
    (RPT-01, K1: their list shows the projects the user owns).
    """
    if not user or not getattr(user, 'is_authenticated', False):
        return []
    if getattr(user, 'role', None) in ('admin', 'sec_admin'):
        return None
    required_rank = _rank(required_level)
    if required_rank < 0:
        return []
    # The map a page already kept for this request (the workbench), else read once: the same four grant sources.
    return sorted(pid for pid, level in request_project_access_map(user).items() if _rank(level) >= required_rank)


# Backward compatibility alias
get_user_product_access_map = get_user_project_access_map


def get_user_portfolio_access_map(user):
    """The explicit grants `user` holds on Products (NativeProduct, table n_product_type): {product_id: level}.

    Direct membership and the user's teams, highest wins. Like `get_user_project_access_map` it has no admin bypass and
    no baseline-viewer fallback, and a read-only role holds no grant (KC-03).
    """
    if not user or not getattr(user, 'is_authenticated', True):
        return {}
    if _is_deactivated(user):
        return {}
    if is_read_only(user):
        return {}
    candidates = {}
    for product_id, level in db.session.query(
            NativeProductMember.product_type_id, NativeProductMember.access_level
    ).filter(NativeProductMember.user_id == user.id).all():
        candidates.setdefault(product_id, []).append(level)
    team_ids = _team_ids_for_user(user.id)
    if team_ids:
        for product_id, level in db.session.query(
                NativeProductTeam.product_type_id, NativeProductTeam.access_level
        ).filter(NativeProductTeam.team_id.in_(team_ids)).all():
            candidates.setdefault(product_id, []).append(level)
    return {pid: _max_level(levels) for pid, levels in candidates.items()}


# -- team grants (owner decision t61, 2026-10-17) ----------------------------------------------------------------------
#
# A team's own 'owner' member may give the team access on a Project or Product only where that person is an owner
# themselves, and at most their own level. Admin and sec_admin keep full rights. The rule reads the person's explicit
# grants (never the baseline 'viewer' every signed-in user has), the level ordering is `ACCESS_LEVELS` through `_rank`.

def _is_grant_admin(user):
    return getattr(user, 'role', None) in ('admin', 'sec_admin')


def may_grant_team_access(user, level=None, *, project_id=None, product_id=None):
    """Whether `user` may give a team (or change or take away its) access on one Project or one Product.

    Pass exactly one of `project_id` / `product_id`. `level` is the level being granted; leave it None for a removal,
    where only the ownership counts. True for admin and sec_admin. Anyone else needs the owner level on that target and
    may grant at most the level they hold there.
    """
    if not user or not getattr(user, 'is_authenticated', False):
        return False
    if _is_grant_admin(user):
        return True
    if (project_id is None) == (product_id is None):
        raise ValueError('Name exactly one of project_id and product_id.')
    if project_id is not None:
        own = get_user_project_access_map(user).get(project_id)
    else:
        own = get_user_portfolio_access_map(user).get(product_id)
    if own != 'owner':
        return False
    return level is None or 0 <= _rank(level) <= _rank(own)


def team_grant_scope(user):
    """The targets `user` may grant team access on: `(project_ids, product_ids)`.

    Each is None for admin and sec_admin (every one) and otherwise a set of ids, possibly empty. An empty set means
    "none", never "no restriction".
    """
    if not user or not getattr(user, 'is_authenticated', False):
        return set(), set()
    if _is_grant_admin(user):
        return None, None
    projects = {pid for pid, level in get_user_project_access_map(user).items() if level == 'owner'}
    products = {pid for pid, level in get_user_portfolio_access_map(user).items() if level == 'owner'}
    return projects, products


def may_change_team_membership(user, team_id):
    """Whether `user` may add a member to team `team_id` or change a member's role (t61 applied to membership).

    True for admin and sec_admin. Anyone else may do so only while every grant the team holds is one they could make
    themselves (`may_grant_team_access` for each Project and Product link): a member gets every grant the team holds,
    so adding one is a grant in everything but name. A team with no grant passes. Removing a member is not covered: it
    never hands out access.
    """
    if not user or not getattr(user, 'is_authenticated', False):
        return False
    if _is_grant_admin(user):
        return True
    for project_id, level in db.session.query(
            NativeProjectTeam.product_id, NativeProjectTeam.access_level
    ).filter(NativeProjectTeam.team_id == team_id).all():
        if not may_grant_team_access(user, level, project_id=project_id):
            return False
    for product_id, level in db.session.query(
            NativeProductTeam.product_type_id, NativeProductTeam.access_level
    ).filter(NativeProductTeam.team_id == team_id).all():
        if not may_grant_team_access(user, level, product_id=product_id):
            return False
    return True


def get_user_project_access_maps_bulk():
    """`get_user_project_access_map` for every user at once: `{user_id: {project_id: access_level}}`.

    The same four grant sources with the same precedence (highest rank wins), read in `get_all_grantees_bulk`'s
    fixed number of queries instead of per user (PERF-02: the Developers page ran them once per user). A user
    with no grant at all has no entry.
    """
    maps = {}
    for project_id, grantees in get_all_grantees_bulk().items():
        for user_id, level in grantees:
            maps.setdefault(user_id, {})[project_id] = level
    return maps


def get_all_grantees_for_project(project_id):
    """Returns [(user_id, effective_access_level)] for all users with direct or team
    grants on a project or its parent Product portfolio.

    One UNION ALL statement in the fixed source sequence (project members, portfolio
    members, project teams, portfolio teams) and earliest-grant order inside each
    source (ISSUE-ASSIGN-01; same shape as `get_primary_owner_name`), so callers on
    pages with a query budget pay one SELECT regardless of team count.
    """
    from sqlalchemy import DateTime, Integer, cast, literal, null, select, union_all

    portfolio_id = select(NativeProject.prod_type_id).where(NativeProject.id == project_id).scalar_subquery()
    no_team = literal(0, Integer)
    no_join = cast(null(), DateTime)
    grants = union_all(
        select(literal(1).label('src'), NativeProjectMember.user_id.label('user_id'),
               NativeProjectMember.access_level.label('level'), NativeProjectMember.granted_at.label('granted'),
               no_team.label('team'), no_join.label('joined'))
        .where(NativeProjectMember.product_id == project_id),
        select(literal(2), NativeProductMember.user_id, NativeProductMember.access_level,
               NativeProductMember.granted_at, no_team, no_join)
        .where(NativeProductMember.product_type_id == portfolio_id),
        select(literal(3), NativeTeamMember.user_id, NativeProjectTeam.access_level, NativeProjectTeam.granted_at,
               NativeProjectTeam.team_id, NativeTeamMember.joined_at)
        .join(NativeTeamMember, NativeTeamMember.team_id == NativeProjectTeam.team_id)
        .where(NativeProjectTeam.product_id == project_id),
        select(literal(4), NativeTeamMember.user_id, NativeProductTeam.access_level, NativeProductTeam.granted_at,
               NativeProductTeam.team_id, NativeTeamMember.joined_at)
        .join(NativeTeamMember, NativeTeamMember.team_id == NativeProductTeam.team_id)
        .where(NativeProductTeam.product_type_id == portfolio_id),
    ).subquery()
    rows = db.session.query(grants.c.user_id, grants.c.level).order_by(
        grants.c.src, grants.c.granted.asc().nullsfirst(), grants.c.team,
        grants.c.joined.asc().nullsfirst(), grants.c.user_id,
    ).all()

    levels_by_user = {}
    for user_id, level in rows:
        cur = levels_by_user.get(user_id)
        if cur is None or _rank(level) > _rank(cur):
            levels_by_user[user_id] = level
    return list(levels_by_user.items())


# Backward compatibility alias
get_all_grantees_for_product = get_all_grantees_for_project


def get_all_grantees_bulk(project_ids=None):
    """Bulk returns {project_id: [(user_id, effective_access_level)]} for given projects (or all projects).
    Executes in a small, fixed number of queries avoiding N+1."""
    from collections import defaultdict

    if project_ids is not None:
        if not project_ids:
            return {}
        rows = db.session.query(NativeProject.id, NativeProject.prod_type_id).filter(
            NativeProject.id.in_(project_ids)
        ).all()
    else:
        rows = db.session.query(NativeProject.id, NativeProject.prod_type_id).all()

    target_project_ids = {r[0] for r in rows}
    product_to_projects = defaultdict(list)
    for pid, ptid in rows:
        if ptid:
            product_to_projects[ptid].append(pid)

    levels_by_proj_user = {pid: {} for pid in target_project_ids}

    def _bump(pid, user_id, level):
        if pid not in levels_by_proj_user:
            return
        cur = levels_by_proj_user[pid].get(user_id)
        if cur is None or _rank(level) > _rank(cur):
            levels_by_proj_user[pid][user_id] = level

    # 1. Direct project members
    pm_q = db.session.query(NativeProjectMember)
    if project_ids is not None:
        pm_q = pm_q.filter(NativeProjectMember.product_id.in_(target_project_ids))
    # Earliest grant first, as `get_all_grantees_for_project` reads them (ISSUE-ASSIGN-01).
    for m in pm_q.order_by(NativeProjectMember.granted_at.asc().nullsfirst(), NativeProjectMember.user_id).all():
        _bump(m.product_id, m.user_id, m.access_level)

    # 2. Portfolio / Product members
    if product_to_projects:
        ptm_q = db.session.query(NativeProductMember).filter(
            NativeProductMember.product_type_id.in_(list(product_to_projects.keys()))
        )
        for m in ptm_q.order_by(NativeProductMember.granted_at.asc().nullsfirst(),
                                NativeProductMember.user_id).all():
            for pid in product_to_projects.get(m.product_type_id, []):
                _bump(pid, m.user_id, m.access_level)

    # 3. Direct project teams
    pt_q = db.session.query(NativeProjectTeam)
    if project_ids is not None:
        pt_q = pt_q.filter(NativeProjectTeam.product_id.in_(target_project_ids))
    project_teams = pt_q.order_by(NativeProjectTeam.granted_at.asc().nullsfirst(), NativeProjectTeam.team_id).all()
    if project_teams:
        team_ids = {pt.team_id for pt in project_teams}
        team_members = db.session.query(NativeTeamMember).filter(
            NativeTeamMember.team_id.in_(team_ids)
        ).order_by(NativeTeamMember.joined_at.asc().nullsfirst(), NativeTeamMember.user_id).all()
        tm_by_team = defaultdict(list)
        for tm in team_members:
            tm_by_team[tm.team_id].append(tm.user_id)
        for pt in project_teams:
            for uid in tm_by_team.get(pt.team_id, []):
                _bump(pt.product_id, uid, pt.access_level)

    # 4. Portfolio / Product teams
    if product_to_projects:
        ptt_q = db.session.query(NativeProductTeam).filter(
            NativeProductTeam.product_type_id.in_(list(product_to_projects.keys()))
        )
        ptt_teams = ptt_q.order_by(NativeProductTeam.granted_at.asc().nullsfirst(), NativeProductTeam.team_id).all()
        if ptt_teams:
            team_ids = {ptt.team_id for ptt in ptt_teams}
            team_members = db.session.query(NativeTeamMember).filter(
                NativeTeamMember.team_id.in_(team_ids)
            ).order_by(NativeTeamMember.joined_at.asc().nullsfirst(), NativeTeamMember.user_id).all()
            tm_by_team = defaultdict(list)
            for tm in team_members:
                tm_by_team[tm.team_id].append(tm.user_id)
            for ptt in ptt_teams:
                for pid in product_to_projects.get(ptt.product_type_id, []):
                    for uid in tm_by_team.get(ptt.team_id, []):
                        _bump(pid, uid, ptt.access_level)

    return {pid: list(users.items()) for pid, users in levels_by_proj_user.items()}


from types import SimpleNamespace


def get_inherited_grantees_for_project(project_id):
    """
    Returns inherited user and team grantees for a project from its parent Product Portfolio (NativeProduct),
    excluding anyone who already holds a direct grant at this project level.
    Returns:
        (inherited_users, inherited_teams) as lists of SimpleNamespace with user_id/team_id, access_level, source.
    """
    prod_type = db.session.query(NativeProduct).join(
        NativeProject, NativeProject.prod_type_id == NativeProduct.id
    ).filter(NativeProject.id == project_id).first()
    if not prod_type:
        return [], []
    prod_type_id = prod_type.id
    source_label = f'Product Portfolio "{prod_type.name}"'

    direct_user_ids = {
        m.user_id for m in db.session.query(NativeProjectMember.user_id).filter_by(product_id=project_id).all()
    }
    direct_team_ids = {
        t.team_id for t in db.session.query(NativeProjectTeam.team_id).filter_by(product_id=project_id).all()
    }

    inherited_users = []
    for m in db.session.query(NativeProductMember).filter_by(product_type_id=prod_type_id).all():
        if m.user_id not in direct_user_ids:
            inherited_users.append(SimpleNamespace(
                user_id=m.user_id,
                access_level=m.access_level,
                source=source_label
            ))

    inherited_teams = []
    for t in db.session.query(NativeProductTeam).filter_by(product_type_id=prod_type_id).all():
        if t.team_id not in direct_team_ids:
            inherited_teams.append(SimpleNamespace(
                team_id=t.team_id,
                access_level=t.access_level,
                source=source_label
            ))

    return inherited_users, inherited_teams


# Backward compatibility alias
get_inherited_grantees_for_product = get_inherited_grantees_for_project


# get_inherited_grantees_for_engagement() lived here. It served only the
# engagement access page, which was removed: an engagement has no grants of its
# own to inherit into, and nothing else ever called it.
def get_primary_owner_for_project(project_id):
    """Returns (user_id, display_name) for the primary owner of a project.
    Resolves a direct/inherited grantee with 'owner' access,
    or (None, 'Unassigned') if no owner is assigned."""
    grantees = get_all_grantees_for_project(project_id)
    if not grantees:
        return None, "Unassigned"

    from models.dashboard import User
    owner_grantees = [g for g in grantees if g[1] == 'owner']
    for uid, level in owner_grantees:
        u = db.session.get(User, uid)
        if u:
            name = u.name or u.email.split('@')[0]
            return u.id, name
    return None, "Unassigned"


# Backward compatibility alias
get_primary_owner_for_product = get_primary_owner_for_project


def get_primary_contacts_for_project(project_id):
    """Returns dict with owner and technical contacts resolved via RBAC:
    {'owner_id': str|None, 'owner_name': str, 'technical_id': str|None, 'technical_name': str}"""
    from models.dashboard import User
    grantees = get_all_grantees_for_project(project_id)

    owner_id, owner_name = None, "Unassigned"
    tech_id, tech_name = None, "Unassigned"

    for uid, level in grantees:
        u = db.session.get(User, uid)
        if not u:
            continue
        display_name = u.name or u.email.split('@')[0]
        if level == 'owner' and owner_id is None:
            owner_id = u.id
            owner_name = display_name
        elif level in ('developer', 'maintainer') and tech_id is None:
            tech_id = u.id
            tech_name = display_name

    return {
        'owner_id': owner_id,
        'owner_name': owner_name,
        'technical_id': tech_id,
        'technical_name': tech_name,
    }


def get_primary_owner_name(project_id):
    """`get_primary_contacts_for_project(project_id)['owner_name']` in one query (MCON-07).

    The same RBAC-only answer -- the first grantee whose effective level is 'owner' and who has a user row, named
    `name or the e-mail's local part`, else "Unassigned"; no fallback to the legacy product-manager field -- from the
    same four grant sources in the same order (project members, portfolio members, project teams' members, portfolio
    teams' members). That function reads them in five or more queries plus one per grantee; Posture's next actions
    need only the owner's name.

    Within one source the rows are in grant order (ISSUE-ASSIGN-01), as there, so a project with several owners in
    the same source names the one granted first.
    """
    from sqlalchemy import DateTime, Integer, cast, literal, null, select, union_all
    from models.dashboard import User

    portfolio_id = select(NativeProject.prod_type_id).where(NativeProject.id == project_id).scalar_subquery()
    no_team = literal(0, Integer)
    no_join = cast(null(), DateTime)
    grants = union_all(
        select(literal(1).label('src'), NativeProjectMember.user_id.label('user_id'),
               NativeProjectMember.access_level.label('level'), NativeProjectMember.granted_at.label('granted'),
               no_team.label('team'), no_join.label('joined'))
        .where(NativeProjectMember.product_id == project_id),
        select(literal(2), NativeProductMember.user_id, NativeProductMember.access_level,
               NativeProductMember.granted_at, no_team, no_join)
        .where(NativeProductMember.product_type_id == portfolio_id),
        select(literal(3), NativeTeamMember.user_id, NativeProjectTeam.access_level, NativeProjectTeam.granted_at,
               NativeProjectTeam.team_id, NativeTeamMember.joined_at)
        .join(NativeTeamMember, NativeTeamMember.team_id == NativeProjectTeam.team_id)
        .where(NativeProjectTeam.product_id == project_id),
        select(literal(4), NativeTeamMember.user_id, NativeProductTeam.access_level, NativeProductTeam.granted_at,
               NativeProductTeam.team_id, NativeTeamMember.joined_at)
        .join(NativeTeamMember, NativeTeamMember.team_id == NativeProductTeam.team_id)
        .where(NativeProductTeam.product_type_id == portfolio_id),
    ).subquery()
    # Earliest grant first inside a source, as `get_all_grantees_for_project` orders them (ISSUE-ASSIGN-01): the
    # grant's timestamp (none counts as the earliest), then the team and the member's join time, then the user.
    rows = db.session.query(grants.c.src, grants.c.user_id, grants.c.level, User.id, User.name, User.email)\
        .outerjoin(User, User.id == grants.c.user_id)\
        .order_by(grants.c.src, grants.c.granted.asc().nullsfirst(), grants.c.team,
                  grants.c.joined.asc().nullsfirst(), grants.c.user_id).all()

    levels_by_user = {}
    users = {}
    for _src, user_id, level, uid, name, email in sorted(rows, key=lambda r: r[0]):
        current = levels_by_user.get(user_id)
        if current is None or _rank(level) > _rank(current):
            levels_by_user[user_id] = level
        if uid is not None:
            users[user_id] = name or email.split('@')[0]
    for user_id, level in levels_by_user.items():
        if level == 'owner' and user_id in users:
            return users[user_id]
    return "Unassigned"


def get_primary_contacts_bulk(project_ids=None):
    """Bulk resolves primary contacts for given project_ids (or all projects) in fixed queries.
    Returns: {project_id: {'owner_id': str|None, 'owner_name': str, 'technical_id': str|None, 'technical_name': str}}"""
    from models.dashboard import User
    grantees_by_proj = get_all_grantees_bulk(project_ids)
    if not grantees_by_proj:
        return {}

    all_user_ids = {uid for grantees in grantees_by_proj.values() for uid, _ in grantees}
    users_map = {}
    if all_user_ids:
        users = db.session.query(User).filter(User.id.in_(all_user_ids)).all()
        for u in users:
            users_map[u.id] = u.name or u.email.split('@')[0]

    contacts_by_proj = {}
    for pid, grantees in grantees_by_proj.items():
        owner_id, owner_name = None, "Unassigned"
        tech_id, tech_name = None, "Unassigned"
        for uid, level in grantees:
            display_name = users_map.get(uid)
            if not display_name:
                continue
            if level == 'owner' and owner_id is None:
                owner_id = uid
                owner_name = display_name
            elif level in ('developer', 'maintainer') and tech_id is None:
                tech_id = uid
                tech_name = display_name
        contacts_by_proj[pid] = {
            'owner_id': owner_id,
            'owner_name': owner_name,
            'technical_id': tech_id,
            'technical_name': tech_name,
        }
    return contacts_by_proj


# Backward compatibility aliases
get_primary_contacts_for_product = get_primary_contacts_for_project
get_primary_contacts_for_products_bulk = get_primary_contacts_bulk
