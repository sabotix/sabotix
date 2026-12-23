"""The last-owner guard: a Project, Product or team is never left with nobody who owns it, except by an administrator.

Without it an owner could revoke every owner on the access panel (themselves included), or a team owner could demote
or remove the last team owner, and the object would then be reachable only through an administrator.

What counts as an owner:

- a Project (`NativeProjectMember`) or a Product (`NativeProductMember`): direct user grants at level `owner`. A team
  grant or an inherited grant does not count, because the panel's revoke and demote controls act on direct user rows;
- a team: members whose role is `owner`.

A deactivated account holds nothing, so it is never counted as an owner: a non-admin cannot leave an object whose only
remaining owner is deactivated (its grant rows are kept, so it counts again once the account is activated). The same
goes for a read-only role (`manager`, KC-03): an old `owner` row of such a person cannot act (the access service ignores
its grants and `read_only_guard` refuses its writes), so it never satisfies the guard either.

Two owners revoking or demoting each other at the same moment must not both pass: each `*_would_lose_last_owner` takes
a row lock on the Project, Product or team (`SELECT ... FOR NO KEY UPDATE`) before it counts, and the lock lasts until the
caller's transaction ends. The guarded routes delete or update the member rows in that same transaction and commit it
(the refusals roll it back through the session teardown), so the second request counts only after the first one's
commit and sees its result. An exempt actor (admin, sec_admin) takes no lock: nothing is refused for them.

admin and sec_admin are exempt (they can always repair an ownerless object). Every function answers a plain
`bool` and writes nothing (it takes a row lock, see above): the route refuses with a fixed message, writes no row and writes no audit row.

Routes that call these (the places a later merge has to keep in step): `routes/config.py` `add_product_user` /
`delete_product_user` (Project) and `add_product_type_user` / `delete_product_type_user` (Product), and
`routes/teams.py` `add_team_member` / `remove_team_member`.
"""
from sqlalchemy import func, select

from models import User, db
from models.native import (NativeProduct, NativeProductMember, NativeProject, NativeProjectMember, NativeTeam,
                           NativeTeamMember)
from utils.roles import DEACTIVATED, READ_ONLY_ROLES

OWNER = 'owner'


def _is_exempt(actor):
    return getattr(actor, 'role', None) in ('admin', 'sec_admin')


def _would_leave_none(actor, owner_ids, leaving_ids):
    """True when `leaving_ids` (owners losing the owner level) are every current owner and `actor` is not exempt."""
    if _is_exempt(actor):
        return False
    owner_ids = set(owner_ids)
    losing = owner_ids & {str(user_id) for user_id in leaving_ids}
    return bool(losing) and not (owner_ids - losing)


def _active(query, user_id_column):
    """`query` limited to rows whose user exists and can act: not deactivated, not a read-only role."""
    return query.join(User, User.id == user_id_column).filter(
        func.coalesce(User.role, '').notin_((DEACTIVATED, *READ_ONLY_ROLES)))


def _lock_parent(actor, model, parent_id):
    """Take the parent row's lock in the caller's transaction, so concurrent owner changes on it count one at a time.

    Nothing is locked for an exempt actor, or when the row does not exist (the route's own lookup refuses that).
    """
    if _is_exempt(actor):
        return
    # FOR NO KEY UPDATE, as the Project edit takes (0.8.18 R1): two guards on one row still queue, but an import
    # inserting a child row (its foreign-key check takes FOR KEY SHARE) does not hold this page up.
    db.session.execute(select(model.id).where(model.id == parent_id).with_for_update(key_share=True)).first()


def project_owner_ids(project_id):
    rows = _active(db.session.query(NativeProjectMember.user_id), NativeProjectMember.user_id).filter(
        NativeProjectMember.product_id == project_id, NativeProjectMember.access_level == OWNER).all()
    return {row[0] for row in rows}


def product_owner_ids(product_id):
    rows = _active(db.session.query(NativeProductMember.user_id), NativeProductMember.user_id).filter(
        NativeProductMember.product_type_id == product_id, NativeProductMember.access_level == OWNER).all()
    return {row[0] for row in rows}


def team_owner_ids(team_id):
    rows = _active(db.session.query(NativeTeamMember.user_id), NativeTeamMember.user_id).filter(
        NativeTeamMember.team_id == team_id, NativeTeamMember.role == OWNER).all()
    return {row[0] for row in rows}


def project_would_lose_last_owner(actor, project_id, leaving_ids):
    """`leaving_ids` are revoked or demoted below owner on Project `project_id`."""
    _lock_parent(actor, NativeProject, project_id)
    return _would_leave_none(actor, project_owner_ids(project_id), leaving_ids)


def product_would_lose_last_owner(actor, product_id, leaving_ids):
    """`leaving_ids` are revoked or demoted below owner on Product `product_id`."""
    _lock_parent(actor, NativeProduct, product_id)
    return _would_leave_none(actor, product_owner_ids(product_id), leaving_ids)


def team_would_lose_last_owner(actor, team_id, leaving_ids):
    """`leaving_ids` are removed from team `team_id` or lose the owner role."""
    _lock_parent(actor, NativeTeam, team_id)
    return _would_leave_none(actor, team_owner_ids(team_id), leaving_ids)
