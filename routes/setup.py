"""ONBOARD-01 part A: the setup checklist page and the two actions of its card; INTEL-ON-01: the answer to the threat
intelligence question (`POST /config/setup/threat-intel`, services/intel_onboarding_service.py).

`GET /config/setup` draws what `services/setup_checklist.py` reads from the installation: no stored progress, no
connection test, no outbound call. `POST /config/setup/card/dismiss` and `/card/restore` store and remove one person's
own "do not show the card" preference; neither changes the installation, so neither is audited (the rule of
`hints.dismiss`).

Admin and security admin only, checked here for the page and both actions; anyone else gets 403 and a signed-out
request is sent to sign in first. The read-only manager's POSTs are refused before this by the central guard
(services/read_only_guard.py). Thin by design: the decisions are the service's.
"""
from functools import wraps

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required

from models import db
from services import intel_onboarding_service, setup_checklist
from services.integrations.connections import reads_connections_once
from utils.audit import human_actor
from utils.errors import internal_error_flash
from utils.safe_redirect import safe_referrer

setup_bp = Blueprint('setup', __name__, url_prefix='/config/setup')


def staff_required(view):
    """403 for everyone but an admin or a security admin. A signed-out request is sent to sign in first."""
    @wraps(view)
    @login_required
    def decorated(*args, **kwargs):
        if not setup_checklist.is_staff(current_user):
            abort(403)
        return view(*args, **kwargs)
    return decorated


@setup_bp.route('')
@staff_required
@reads_connections_once
def index():
    role = current_user.role
    items = setup_checklist.evaluate(db.session)
    # Only the links this role's routes open are drawn (a sec_admin gets no link to an administrator's page).
    rows = [{'item': item,
             'links': [(link.label, url_for(link.endpoint, **dict(link.values))) for link in item.links_for(role)],
             'needs_admin': item.needs_admin(role)} for item in items]
    groups = [(group, label, [row for row in rows if row['item'].group == group])
              for group, label, _items in setup_checklist.by_group(items)]
    return render_template('setup/index.html', groups=groups,
                           intel_card=intel_onboarding_service.card(db.session, current_user),
                           card_dismissed=setup_checklist.card_dismissed(db.session, current_user))


@setup_bp.route('/card/dismiss', methods=['POST'])
@staff_required
def dismiss_card():
    """"Do not show this card": back to the page the card was on."""
    try:
        setup_checklist.dismiss_card(current_user)
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('SETUP_CARD_DISMISS', exc, gettext('Your choice could not be saved.'))
    # The page the form was on, when it is this site's (utils/safe_redirect.py); else the Projects page.
    return redirect(safe_referrer() or url_for('dashboard.index'))


@setup_bp.route('/card/restore', methods=['POST'])
@staff_required
def restore_card():
    """Show the card again; the button is on the checklist page, so that is where the answer goes."""
    try:
        setup_checklist.restore_card(current_user)
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('SETUP_CARD_RESTORE', exc, gettext('Your choice could not be saved.'))
    return redirect(url_for('setup.index'))


@setup_bp.route('/threat-intel', methods=['POST'])
@staff_required
def threat_intel():
    """INTEL-ON-01: "Turn on and download now" or "Keep off". The read-only role and the shared account of a public demo
    are refused before this (services/read_only_guard.py)."""
    choice = request.form.get('choice')
    if choice not in intel_onboarding_service.CHOICES:
        abort(400)
    try:
        outcome = intel_onboarding_service.answer(choice, human_actor(current_user))
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('SETUP_THREAT_INTEL', exc, gettext('Your answer could not be saved. Nothing was changed.'))
    else:
        if outcome == intel_onboarding_service.ALREADY_ANSWERED:
            flash(gettext('This question was already answered. Nothing was changed.'), 'info')
        elif outcome == intel_onboarding_service.NOT_ASKED:
            flash(gettext('The intel feed is on and carries this data. Nothing was changed.'), 'info')
        elif outcome == intel_onboarding_service.NOT_STARTED:
            flash(gettext('Threat intelligence downloads are on, but the first download could not be started. It runs '
                          'tonight, or use Fetch now.'), 'warning')
        elif choice == intel_onboarding_service.ON:
            flash(gettext('Threat intelligence downloads are on. The first download has started.'), 'success')
        else:
            flash(gettext('Threat intelligence downloads stay off.'), 'success')
    # The page the form was on, when it is this site's (utils/safe_redirect.py); else the checklist.
    return redirect(safe_referrer() or url_for('setup.index'))
