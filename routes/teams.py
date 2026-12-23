from flask import Blueprint, render_template, request, flash, redirect, url_for, current_app
from flask_babel import gettext, ngettext
from flask_login import login_required, current_user
from functools import wraps

from models import (
    db, User, NativeTeam, NativeTeamMember, NativeProject, NativeProjectTeam,
    NativeProduct, NativeProductTeam
)
from services.access_service import (
    ACCESS_LEVELS, TEAM_ROLES, is_deactivated, may_change_team_membership, may_grant_team_access, team_grant_scope
)
from services.last_owner_guard import team_would_lose_last_owner
from services.scope_options_service import options_for
from utils.audit import commit_audited_transaction, human_actor, log_action
from utils.helpers import ascii_int

teams_bp = Blueprint('teams', __name__)

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role not in ('admin', 'sec_admin'):
            flash(gettext("You do not have permission to access this page."), "danger")
            return redirect(url_for('dashboard.index'))
        return f(*args, **kwargs)
    return decorated_function


def _is_team_owner(team_id, user_id):
    return db.session.query(NativeTeamMember).filter_by(
        team_id=team_id, user_id=user_id, role='owner'
    ).first() is not None


def _is_team_member(team_id, user_id):
    return db.session.query(NativeTeamMember).filter_by(team_id=team_id, user_id=user_id).first() is not None


def _may_view_team(team_id, user=None):
    """Who may read a team's page (member names, e-mails, roles, the Projects and Products it can access).

    admin, sec_admin and the members of that team, in any role. Nobody else: a team's membership and its grants say
    who holds access where. The teams list is admin-only already, and the access panels offer team names only.
    """
    user = user or current_user
    return user.is_authenticated and (user.role in ('admin', 'sec_admin') or _is_team_member(team_id, user.id))


def _audited_commit(action, target_type, target_id, detail):
    """Commit the staged change and its audit row as one transaction (a failed audit insert rolls the change back).

    `log_action` is passed as the stage function from this module, which keeps the route-level fault-injection seam
    the grant-audit tests use.
    """
    return commit_audited_transaction(
        action, target_type=target_type, target_id=target_id, detail=detail,
        session=db.session, stage=log_action, actor=human_actor(current_user))


def _refuse_project_grant(team_id):
    flash(gettext("You can only change a team's access on Projects where you are an owner."), "danger")
    return redirect(url_for('teams.team_detail', id=team_id))


def _refuse_product_grant(team_id):
    flash(gettext("You can only change a team's access on Products where you are an owner."), "danger")
    return redirect(url_for('teams.team_detail', id=team_id))


def _refuse_last_team_owner(team_id):
    db.session.rollback()    # nothing was written; releases the last-owner guard's row lock
    flash(gettext("This would leave the team with no owner. Make another member an owner first, or ask an administrator."), "danger")
    return redirect(url_for('teams.team_detail', id=team_id))


def _refuse_member_change(team_id):
    # One msgid for this flash and the Add Member modal band (templates/teams/detail.html).
    flash(gettext("Only an administrator can add members to this team or change their roles: it holds access on Projects or Products you do not own."), "danger")
    return redirect(url_for('teams.team_detail', id=team_id))


def team_manager_required(f):
    """Allows global admin/sec_admin, or a user who is themselves an 'owner'
    member of this specific team, to manage its membership and access grants."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        team_id = kwargs.get('id')
        if not current_user.is_authenticated or not (
            current_user.role in ('admin', 'sec_admin') or _is_team_owner(team_id, current_user.id)
        ):
            flash(gettext("You do not have permission to manage this team."), "danger")
            if not _may_view_team(team_id):
                # The team page would refuse this person too: go straight to the dashboard, one message.
                return redirect(url_for('dashboard.index'))
            return redirect(url_for('teams.team_detail', id=team_id))
        return f(*args, **kwargs)
    return decorated_function


@teams_bp.route('/teams', methods=['GET', 'POST'])
@login_required
@admin_required
def list_teams():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        description = request.form.get('description', '').strip()
        
        if not name:
            flash(gettext("Team Name is required."), "danger")
            return redirect(url_for('teams.list_teams'))

        # Check duplicate team
        existing = db.session.query(NativeTeam).filter_by(name=name).first()
        if existing:
            flash(gettext("Team '%(name)s' already exists.", name=name), "danger")
            return redirect(url_for('teams.list_teams'))

        team = NativeTeam(
            name=name,
            description=description,
            created_by=current_user.id
        )
        db.session.add(team)
        db.session.flush()
        _audited_commit("create_team", "team", str(team.id), f"Created team {name}")
        flash(gettext("Team created successfully."), "success")
        # The team's page is where its members are added.
        return redirect(url_for('teams.team_detail', id=team.id))

    teams = db.session.query(NativeTeam).all()
    # Map member counts
    member_counts = {}
    for t in teams:
        member_counts[t.id] = db.session.query(NativeTeamMember).filter_by(team_id=t.id).count()

    return render_template('teams/list.html', teams=teams, member_counts=member_counts)


@teams_bp.route('/teams/<int:id>', methods=['GET'])
@login_required
def team_detail(id):
    team = db.session.query(NativeTeam).get_or_404(id)

    if not _may_view_team(team.id):
        flash(gettext("You do not have permission to view this team."), "danger")
        return redirect(url_for('dashboard.index'))

    can_manage_team = current_user.role in ('admin', 'sec_admin') or _is_team_owner(team.id, current_user.id)

    # Get members
    members = db.session.query(NativeTeamMember).filter_by(team_id=team.id).all()
    member_details = []
    for m in members:
        user = db.session.get(User, m.user_id)
        if user:
            member_details.append({
                'user_id': m.user_id,
                'name': user.name or user.email.split('@')[0],
                'email': user.email,
                'role': m.role,
                'joined_at': m.joined_at
            })

    # Get product links & product type links
    product_links = db.session.query(NativeProjectTeam).filter_by(team_id=team.id).all()
    product_type_links = db.session.query(NativeProductTeam).filter_by(team_id=team.id).all()

    # Keycloak sync runs on a periodic background job (app.py) now, not
    # inline on every page load -- this route just reads the local table.
    # Only the Add Member modal reads it, and that modal exists for a manager only: nobody else is sent the list.
    # A deactivated account is not offered: add_team_member refuses it (ACCESS-R6), as the access panels do.
    all_users = ([u for u in db.session.query(User).order_by(User.name).all() if not is_deactivated(u)]
                 if can_manage_team else [])

    # Owner decision t61: a team owner who is not admin/sec_admin may grant only on the Projects and Products they own
    # themselves; the form offers no more than the routes accept. None means every one (admin, sec_admin).
    # The two grant pickers are `ui.scope_select` over `options_for(.., 'grant')` (SELECTOR-STD-01 P6): the same
    # `team_grant_scope` the POST routes ask through `may_grant_team_access`. Only a manager gets the modals.
    grantable_project_ids, grantable_product_ids = team_grant_scope(current_user)
    grant_project_options = grant_product_options = None
    if can_manage_team:
        grant_project_options = options_for(current_user, 'grant', kind='project')
        grant_product_options = options_for(current_user, 'grant', kind='product')

    # Owner decision t61 applied to membership: only ever narrows `can_manage_team`.
    can_change_members = (not can_manage_team) or may_change_team_membership(current_user, team.id)

    return render_template(
        'teams/detail.html',
        team=team,
        members=member_details,
        product_links=product_links,
        product_type_links=product_type_links,
        all_users=all_users,
        grant_project_options=grant_project_options,
        grant_product_options=grant_product_options,
        can_manage_team=can_manage_team,
        can_change_members=can_change_members,
        grantable_project_ids=grantable_project_ids,
        grantable_product_ids=grantable_product_ids
    )


@teams_bp.route('/teams/<int:id>/members', methods=['POST'])
@login_required
@team_manager_required
def add_team_member(id):
    team = db.session.query(NativeTeam).get_or_404(id)
    user_ids = request.form.getlist('user_id')
    if not user_ids and request.form.get('user_id'):
        user_ids = [request.form.get('user_id')]
    user_ids = [uid.strip() for uid in user_ids if uid and uid.strip()]
    role = request.form.get('role', 'member')

    if not user_ids:
        flash(gettext("User is required."), "danger")
        return redirect(url_for('teams.team_detail', id=team.id))

    if role not in TEAM_ROLES:
        flash(gettext("Invalid role."), "danger")
        return redirect(url_for('teams.team_detail', id=team.id))

    # A member gets every grant the team holds: the t61 rule applies to membership too. Nothing is written or audited.
    # Asked before any user is looked up: a caller without authority gets this refusal whatever the user id is, so the
    # "not found" and "deactivated" refusals below tell them nothing about an account or its name.
    if not may_change_team_membership(current_user, team.id):
        return _refuse_member_change(team.id)

    # n_team_member.user_id carries no foreign key, so an unknown id would be stored as a member nobody can see.
    # Check every id before the first row is written: one unknown id refuses the whole request.
    users_by_id = {u.id: u for u in db.session.query(User).filter(User.id.in_(user_ids)).all()}
    if any(uid not in users_by_id for uid in user_ids):
        flash(gettext("One or more selected users were not found."), "danger")
        return redirect(url_for('teams.team_detail', id=team.id))

    # ACCESS-R6: a deactivated account holds nothing, and a member row would give it every grant the team holds the
    # day it is activated again. Same sentence as the access panels; nothing is written or audited.
    for uid in user_ids:
        member_user = users_by_id[uid]
        if is_deactivated(member_user):
            flash(gettext('%(name)s is deactivated and cannot be given access.',
                          name=member_user.name or member_user.email or member_user.id), "danger")
            return redirect(url_for('teams.team_detail', id=team.id))

    # An owner given a lower role is a removal of the owner; the last one stays unless an administrator acts.
    demoted_ids = [row.user_id for row in db.session.query(NativeTeamMember).filter(
        NativeTeamMember.team_id == team.id, NativeTeamMember.user_id.in_(user_ids),
        NativeTeamMember.role == 'owner').all()] if role != 'owner' else []
    if demoted_ids and team_would_lose_last_owner(current_user, team.id, demoted_ids):
        return _refuse_last_team_owner(team.id)

    added_count = 0
    added_ids = []
    changed = []
    for uid in user_ids:
        existing = db.session.query(NativeTeamMember).filter_by(team_id=team.id, user_id=uid).first()
        if not existing:
            member = NativeTeamMember(
                team_id=team.id,
                user_id=uid,
                role=role
            )
            db.session.add(member)
            added_count += 1
            added_ids.append(uid)
        else:
            changed.append(f"{uid} (was {existing.role})")
            existing.role = role

    detail = f"Team {team.name} (id {team.id}): role {role}"
    if added_ids:
        detail += f"; added {len(added_ids)} user(s): {', '.join(added_ids)}"
    if changed:
        detail += f"; set role of {len(changed)} existing user(s): {', '.join(changed)}"
    _audited_commit("add_team_member", "team_member", str(id), detail)
    flash(ngettext("Member added successfully.", "Added %(num)s members successfully.", added_count), "success")
    return redirect(url_for('teams.team_detail', id=team.id))


@teams_bp.route('/teams/<int:id>/members/delete', methods=['POST'])
@login_required
@team_manager_required
def remove_team_member(id):
    team = db.session.query(NativeTeam).get_or_404(id)
    user_id = request.form.get('user_id')

    member = db.session.query(NativeTeamMember).filter_by(team_id=team.id, user_id=user_id).first()
    if member:
        if member.role == 'owner' and team_would_lose_last_owner(current_user, team.id, [member.user_id]):
            return _refuse_last_team_owner(team.id)
        removed_role = member.role
        db.session.delete(member)
        _audited_commit("remove_team_member", "team_member", str(id),
                        f"Removed user {user_id} (role {removed_role}) from team {team.name} (id {team.id})")
        flash(gettext("Member removed successfully."), "success")
    else:
        flash(gettext("Member not found."), "danger")

    return redirect(url_for('teams.team_detail', id=team.id))


@teams_bp.route('/teams/<int:id>/products', methods=['POST'])
@login_required
@team_manager_required
def add_team_product(id):
    team = db.session.query(NativeTeam).get_or_404(id)
    raw_product_id = request.form.get('product_id')
    access_level = request.form.get('access_level', 'viewer')

    if not raw_product_id:
        flash(gettext("Project selection is required."), "danger")
        return redirect(url_for('teams.team_detail', id=team.id))

    product_id = ascii_int(raw_product_id, minimum=1)
    if product_id is None or db.session.get(NativeProject, product_id) is None:
        flash(gettext("Project not found."), "danger")
        return redirect(url_for('teams.team_detail', id=team.id))

    if access_level not in ACCESS_LEVELS:
        flash(gettext("Invalid access level."), "danger")
        return redirect(url_for('teams.team_detail', id=team.id))

    # Owner decision t61 (2026-10-17): only where the person is an owner themselves, at most their own level.
    if not may_grant_team_access(current_user, access_level, project_id=product_id):
        return _refuse_project_grant(team.id)

    existing = db.session.query(NativeProjectTeam).filter_by(team_id=team.id, product_id=product_id).first()
    if existing:
        old_level = existing.access_level
        existing.access_level = access_level
        _audited_commit("update_team_product", "product_team", str(id),
                        f"Updated project {product_id} access level for team {team.name} (id {team.id}): "
                        f"was {old_level}, now {access_level}")
        flash(gettext("Project access level updated successfully."), "success")
        return redirect(url_for('teams.team_detail', id=team.id))

    link = NativeProjectTeam(
        team_id=team.id,
        product_id=product_id,
        access_level=access_level,
        granted_by=current_user.id
    )
    db.session.add(link)
    _audited_commit("add_team_product", "product_team", str(id),
                    f"Assigned project {product_id} to team {team.name} (id {team.id}) at level {access_level}")
    flash(gettext("Project assigned to team successfully."), "success")
    return redirect(url_for('teams.team_detail', id=team.id))


@teams_bp.route('/teams/<int:id>/products/delete', methods=['POST'])
@login_required
@team_manager_required
def remove_team_product(id):
    team = db.session.query(NativeTeam).get_or_404(id)
    product_id = ascii_int(request.form.get('product_id'), minimum=1)

    link = db.session.query(NativeProjectTeam).filter_by(team_id=team.id, product_id=product_id).first() \
        if product_id is not None else None
    if link:
        if not may_grant_team_access(current_user, project_id=product_id):
            return _refuse_project_grant(team.id)
        old_level = link.access_level
        db.session.delete(link)
        _audited_commit("remove_team_product", "product_team", str(id),
                        f"Unassigned project {product_id} from team {team.name} (id {team.id}); level was {old_level}")
        flash(gettext("Project unassigned successfully."), "success")
    else:
        flash(gettext("Project mapping not found."), "danger")

    return redirect(url_for('teams.team_detail', id=team.id))


@teams_bp.route('/teams/<int:id>/product_types', methods=['POST'])
@login_required
@team_manager_required
def add_team_product_type(id):
    team = db.session.query(NativeTeam).get_or_404(id)
    raw_product_type_id = request.form.get('product_type_id')
    access_level = request.form.get('access_level', 'viewer')

    if not raw_product_type_id:
        flash(gettext("Product selection is required."), "danger")
        return redirect(url_for('teams.team_detail', id=team.id))

    product_type_id = ascii_int(raw_product_type_id, minimum=1)
    if product_type_id is None or db.session.get(NativeProduct, product_type_id) is None:
        flash(gettext("Product not found."), "danger")
        return redirect(url_for('teams.team_detail', id=team.id))

    if access_level not in ACCESS_LEVELS:
        flash(gettext("Invalid access level."), "danger")
        return redirect(url_for('teams.team_detail', id=team.id))

    # Owner decision t61 (2026-10-17): only where the person is an owner themselves, at most their own level.
    if not may_grant_team_access(current_user, access_level, product_id=product_type_id):
        return _refuse_product_grant(team.id)

    existing = db.session.query(NativeProductTeam).filter_by(team_id=team.id, product_type_id=product_type_id).first()
    if existing:
        old_level = existing.access_level
        existing.access_level = access_level
        _audited_commit("update_team_product_type", "product_type_team", str(id),
                        f"Updated product {product_type_id} access level for team {team.name} (id {team.id}): "
                        f"was {old_level}, now {access_level}")
        flash(gettext("Product access level updated successfully."), "success")
        return redirect(url_for('teams.team_detail', id=team.id))

    link = NativeProductTeam(
        team_id=team.id,
        product_type_id=product_type_id,
        access_level=access_level,
        granted_by=current_user.id
    )
    db.session.add(link)
    _audited_commit("add_team_product_type", "product_type_team", str(id),
                    f"Assigned product {product_type_id} to team {team.name} (id {team.id}) at level {access_level}")
    flash(gettext("Product assigned to team successfully."), "success")
    return redirect(url_for('teams.team_detail', id=team.id))


@teams_bp.route('/teams/<int:id>/product_types/delete', methods=['POST'])
@login_required
@team_manager_required
def remove_team_product_type(id):
    team = db.session.query(NativeTeam).get_or_404(id)
    product_type_id = ascii_int(request.form.get('product_type_id'), minimum=1)

    link = db.session.query(NativeProductTeam).filter_by(team_id=team.id, product_type_id=product_type_id).first() \
        if product_type_id is not None else None
    if link:
        if not may_grant_team_access(current_user, product_id=product_type_id):
            return _refuse_product_grant(team.id)
        old_level = link.access_level
        db.session.delete(link)
        _audited_commit("remove_team_product_type", "product_type_team", str(id),
                        f"Unassigned product {product_type_id} from team {team.name} (id {team.id}); level was {old_level}")
        flash(gettext("Product unassigned successfully."), "success")
    else:
        flash(gettext("Product mapping not found."), "danger")

    return redirect(url_for('teams.team_detail', id=team.id))
