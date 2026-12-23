from flask import Blueprint, render_template, current_app, abort, redirect, url_for
from flask_login import login_required, current_user
from functools import wraps
from routes.dashboard import get_cached_products
from models import db, User
from routes.profile import ADMIN_VIEW_ROLES
from services.access_service import get_user_project_access_maps_bulk, _rank
from utils.safe_redirect import safe_local_path

developer_bp = Blueprint('developer', __name__)


def admin_or_secadmin_required(f):
    """Restrict access to admin and sec_admin roles."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role not in ('admin', 'sec_admin'):
            abort(403)
        return f(*args, **kwargs)
    return decorated


@developer_bp.route('/developers')
@login_required
@admin_or_secadmin_required
def developer_list():
    """List all developers with aggregate security stats based on RBAC access."""
    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    cached = get_cached_products()
    # Developer scores and grades are a ranking, so parked projects come out.
    from services.scope_service import metric_scope
    products = metric_scope(cached['products'])
    products_by_id = {p['info']['id']: p for p in products}

    min_rank = _rank('developer')
    all_users = db.session.query(User).filter(User.role != 'deactivated').all()

    # PERF-02: every user's access map in six queries instead of six per user, and the grading settings once
    # instead of once per grade (this page issued 624 queries for 40 users).
    access_maps = get_user_project_access_maps_bulk()
    grading_settings = dojo_service.get_grading_settings()

    dev_list = []
    for u in all_users:
        access_map = access_maps.get(u.id, {})
        user_products = [
            products_by_id[pid] for pid, level in access_map.items()
            if pid in products_by_id and _rank(level) >= min_rank
        ]
        if not user_products:
            continue

        dev = {
            'name': u.name or (u.email.split('@')[0] if u.email else 'Developer'),
            'user_id': u.id,
            'projects': [p['info']['name'] for p in user_products],
            'active': sum(p['stats']['active'] for p in user_products),
            'critical': sum(p['stats']['critical'] for p in user_products),
            'high': sum(p['stats']['high'] for p in user_products),
            'mitigated': sum(p['stats']['mitigated'] for p in user_products),
            'breaches': sum(p['stats']['breaches'] for p in user_products),
            'total': sum(p['stats']['total'] for p in user_products),
            'score': sum(p['stats']['score'] for p in user_products),
        }

        # Calculate grade
        grade, grade_class = dojo_service.calculate_security_grade(dev, grading_settings=grading_settings)
        dev['grade'] = grade
        dev['grade_class'] = grade_class

        # Calculate compliance rate
        if dev['active'] > 0:
            dev['compliance'] = round(max(0, (dev['active'] - dev['breaches']) / dev['active'] * 100), 1)
        elif len(dev['projects']) > 0:
            dev['compliance'] = 100.0
        else:
            dev['compliance'] = 0.0

        dev_list.append(dev)

    # Sort by score descending (highest risk first)
    dev_list.sort(key=lambda x: x['score'], reverse=True)

    return render_template('developers.html', developers=dev_list)


@developer_bp.route('/developer/<user_id>')
@login_required
def developer_profile(user_id):
    """The old scorecard address: it now lives in the Profile (PROFILE-02 follow-up, 0.9.3), so this only redirects.

    Who may open a scorecard has not changed: a person their own, admin and sec_admin anyone's. Everyone else gets a
    404 for a foreign id, and so does an id that matches no dashboard user, so this route is still not an
    identity-existence oracle. Own id goes to `/profile/#scorecard`, another person's to `/profile/<id>#scorecard`
    (which re-checks the viewer's role, and audits the view as `profile_viewed`).
    """
    if str(current_user.id) == str(user_id):
        target = url_for('profile.index') + '#scorecard'
    elif current_user.role in ADMIN_VIEW_ROLES and db.session.get(User, str(user_id)) is not None:
        target = url_for('profile.person_profile', user_id=str(user_id)) + '#scorecard'
    else:
        abort(404)
    return redirect(safe_local_path(target) or url_for('profile.index'))
