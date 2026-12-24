"""Per-user preference actions: the interface language (I18N-01), hints (WN-06) and e-mail notifications
(NOTIF-01).

The forms are drawn on the Profile page (PROFILE-01, routes/profile.py); these endpoints keep their URLs and send the
person back there."""
import logging

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for
from flask_babel import gettext
from flask_login import current_user, login_required

from models import db
from services import demo_mode, hints, notification_pref_service
from services.locale_service import normalize_locale
from utils.audit import human_actor, log_action
from utils.helpers import ascii_int
from utils.safe_redirect import safe_local_path

logger = logging.getLogger(__name__)

preferences_bp = Blueprint('preferences', __name__, url_prefix='/preferences')


@preferences_bp.route('/locale', methods=['POST'])
@login_required
def set_locale():
    raw = (request.form.get('locale') or '').strip()
    if raw == '':
        new = None
    else:
        new = normalize_locale(raw)
        # Only the exact codes the selector offers; 'tr_TR' is not a form value.
        if new is None or new != raw.lower():
            abort(400)

    if demo_mode.is_shared_account(current_user):
        # A public demo's shared account: the language is this visitor's, not everybody's.
        session[demo_mode.LOCALE_SESSION_KEY] = new
        return redirect(safe_local_path(request.form.get('next')) or url_for('dashboard.index'))

    old = current_user.locale
    if old != new:
        current_user.locale = new
        db.session.commit()
        log_action('user_locale_change', target_type='user', target_id=str(current_user.id),
                   detail=f"{old or 'default'} -> {new or 'default'}",
                   actor=human_actor(current_user))

    return redirect(safe_local_path(request.form.get('next')) or url_for('dashboard.index'))


@preferences_bp.route('/', methods=['GET'])
@login_required
def index():
    """PROFILE-01: the preferences live on the Profile page now. The redirect carries no fragment of its own, so a
    browser keeps the one the old link had (`/preferences/#hints` lands on the Profile page's own `#hints`)."""
    return redirect(url_for('profile.index'))


def _back_to_hints():
    return redirect(safe_local_path(request.form.get('next')) or url_for('profile.index') + '#hints')


@preferences_bp.route('/hints', methods=['POST'])
@login_required
def save_hints():
    frequency = (request.form.get('frequency') or '').strip() or None
    kinds = request.form.getlist('kinds')
    enabled = request.form.get('enabled') == 'on'
    try:
        hints.save_preferences(current_user, enabled, frequency, kinds)
    except ValueError:
        abort(400)
    log_action('user_hint_preferences_change', target_type='user', target_id=str(current_user.id),
               detail=f"enabled={enabled} frequency={frequency or 'default'} kinds={','.join(kinds) or '-'}",
               actor=human_actor(current_user))
    flash(gettext('Your hint preferences are saved.'), 'success')
    return _back_to_hints()


@preferences_bp.route('/hints/reset', methods=['POST'])
@login_required
def reset_hints():
    """Seen hints may come back; the ones marked "Don't show this again" stay hidden."""
    hints.reset_seen(current_user)
    flash(gettext('Hints you have seen can show again. The ones you hid for good stay hidden.'), 'success')
    return _back_to_hints()


def _back_to_notifications():
    return redirect(url_for('profile.index') + '#email-notifications')


@preferences_bp.route('/email-notifications', methods=['POST'])
@login_required
def save_email_notifications():
    """The person's general e-mail notification setting (NOTIF-01). It takes no user id: the row written is always the
    signed-in person's."""
    try:
        changed = notification_pref_service.set_global(current_user, request.form.get('level'),
                                                       request.form.getlist('kinds'))
    except ValueError:
        abort(400)
    if changed:
        flash(gettext('Your e-mail notification setting is saved.'), 'success')
    else:
        flash(gettext('Nothing changed: this is already your setting.'), 'info')
    return _back_to_notifications()


@preferences_bp.route('/email-notifications/project', methods=['POST'])
@login_required
def save_project_email_notifications():
    """The person's own setting for one project; the level `global` removes it, so the general one applies again."""
    project_id = ascii_int(request.form.get('project_id'), minimum=1)
    if project_id is None:
        abort(404)
    level = request.form.get('level')
    try:
        changed = notification_pref_service.set_project(current_user, project_id, level,
                                                        request.form.getlist('kinds'))
    except ValueError:
        abort(400)
    except notification_pref_service.UnknownProject:
        abort(404)
    if not changed:
        flash(gettext('Nothing changed: this is already your setting.'), 'info')
    elif level == notification_pref_service.LEVEL_ALL:
        flash(gettext('Your general setting applies to this project again.'), 'success')
    else:
        flash(gettext('Your own setting for this project is saved.'), 'success')
    return _back_to_notifications()
