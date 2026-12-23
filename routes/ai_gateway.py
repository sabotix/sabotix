"""INT-06 part G: the administrator's switch for the included AI service (the AI gateway) and its connection test.

Three POST endpoints, admin only. The AI Review tab's card that draws the data notice and calls them is INT-06-H; until
then these are the whole of "turn it on with the data notice": the form carries the notice version it showed and the
acknowledgement, and `ai_gateway_service.enable` records the acceptance together with the switch and its audit row.
The switch is off in every installation until somebody does (INT-06 K9).
"""
import logging
from functools import wraps

from flask import Blueprint, current_app, flash, jsonify, redirect, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required

from services import ai_gateway_service
from utils.errors import AdminInputError, log_internal_error

logger = logging.getLogger(__name__)

ai_gateway_bp = Blueprint('ai_gateway', __name__)


def _admin_only(view):
    """Turning a source-code recipient on is an administrator's decision, not a security administrator's."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            flash(gettext('You do not have permission to access this page.'), 'danger')
            return redirect(url_for('dashboard.index'))
        return view(*args, **kwargs)
    return wrapper


def _admin_only_json(view):
    """The same rule for the JSON endpoint: a 403 JSON answer, not a redirect the page's script cannot read."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            return jsonify({'success': False,
                            'message': gettext('You do not have permission to access this page.')}), 403
        return view(*args, **kwargs)
    return wrapper


def _back():
    return redirect(url_for('config.settings', category='ai-review'))


def _notice_version(raw):
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


@ai_gateway_bp.route('/config/ai-gateway/enable', methods=['POST'])
@login_required
@_admin_only
def enable():
    """Turn the included AI service on. Needs `acknowledge` (the checkbox) and the `notice_version` the page showed."""
    from models import db
    if not request.form.get('acknowledge'):
        flash(gettext('Read the data notice and tick the box to turn the included AI service on.'), 'warning')
        return _back()
    settings = current_app.config.get('SETTINGS_SERVICE')
    try:
        ai_gateway_service.enable(current_user, settings, notice_version=_notice_version(request.form.get('notice_version')))
    except AdminInputError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'warning')
        return _back()
    except Exception as exc:  # noqa: BLE001 -- the text of an unexpected error never reaches the page (SEC-07)
        db.session.rollback()
        from utils.errors import internal_error_flash
        internal_error_flash('AI_GATEWAY_ENABLE', exc, gettext('The included AI service could not be turned on.'))
        return _back()
    flash(gettext('The included AI service is on. Reviews now go through the subscription\'s gateway when no other '
                  'provider comes first.'), 'success')
    return _back()


@ai_gateway_bp.route('/config/ai-gateway/disable', methods=['POST'])
@login_required
@_admin_only
def disable():
    from models import db
    settings = current_app.config.get('SETTINGS_SERVICE')
    try:
        ai_gateway_service.disable(current_user, settings)
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        from utils.errors import internal_error_flash
        internal_error_flash('AI_GATEWAY_DISABLE', exc, gettext('The included AI service could not be turned off.'))
        return _back()
    flash(gettext('The included AI service is off.'), 'success')
    return _back()


@ai_gateway_bp.route('/config/ai-gateway/priority', methods=['POST'])
@login_required
@_admin_only
def set_priority():
    """The gateway's place in the provider order (lower runs first; 40 by default, after the customer's own keys)."""
    from models import db
    settings = current_app.config.get('SETTINGS_SERVICE')
    try:
        value = ai_gateway_service.set_priority(current_user, settings, request.form.get('priority'))
    except AdminInputError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'warning')
        return _back()
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        from utils.errors import internal_error_flash
        internal_error_flash('AI_GATEWAY_PRIORITY', exc, gettext('The priority could not be saved.'))
        return _back()
    flash(gettext('The included AI service priority is %(value)s.', value=value), 'success')
    return _back()


@ai_gateway_bp.route('/config/ai-gateway/test', methods=['POST'])
@login_required
@_admin_only_json
def test_connection():
    """One `GET /ai/v1/usage`: reachable, accepted, and how many reviews the licence has left. Counts as no review."""
    settings = current_app.config.get('SETTINGS_SERVICE')
    try:
        result = ai_gateway_service.check_connection(settings)
    except Exception as exc:  # noqa: BLE001
        reference = log_internal_error('AI_GATEWAY_TEST', exc)
        return jsonify({'success': False, 'message': gettext('The connection could not be tested (reference %(reference)s).',
                                                             reference=reference)})
    if not result['ok']:
        return jsonify({'success': False, 'message': result['sentence']})
    return jsonify({'success': True, 'message': gettext('The gateway accepted the licence key.'),
                    'usage': ai_gateway_service.usage_view(result['usage'])})
