"""TOK-SELF-01: a person's own API tokens (self-service), the POST side of the "My API tokens" section.

The section itself is `templates/partials/my_tokens.html`, drawn on the person's own page (Profile) from
`api_token_service.my_tokens_context` (also a Jinja global, so the partial can be included anywhere). Every rule is in
`services/self_service_token_service.py`; these routes only read the form and answer.

- A new token is shown once on its own page (`my_tokens/created.html`, `Cache-Control: no-store`): never redirected,
  flashed, put in the session or in a URL, never logged.
- A refusal and a revoke come back to the section as a flash.
"""
from flask import Blueprint, flash, make_response, redirect, render_template, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required
from werkzeug.routing import BuildError

from models import db
from services import self_service_token_service as self_tokens
from utils.cache_headers import no_store
from utils.errors import internal_error_flash, log_internal_error

my_tokens_bp = Blueprint('my_tokens', __name__, url_prefix='/my-tokens')

#: The section's anchor on the person's page.
ANCHOR = '#api-tokens'


@my_tokens_bp.app_template_global('my_tokens_context')
def _my_tokens_context_global():
    """The partial's data for the signed-in person, or None (the partial then draws nothing)."""
    from services.api_token_service import my_tokens_context
    return my_tokens_context(current_user)


def section_url():
    """The person's own page at the section: Profile (PROFILE-01), or My preferences on a tree without it."""
    try:
        return url_for('profile.index') + ANCHOR
    except BuildError:
        return url_for('preferences.index') + ANCHOR


def _target(raw):
    """'portfolio:<id>' or 'project:<id>' from the form as keyword arguments for the service; {} for anything else."""
    kind, _sep, value = str(raw or '').partition(':')
    if kind in ('portfolio', 'project') and value.isascii() and value.isdigit():
        return {f'{kind}_id': int(value)}
    return {}


@my_tokens_bp.route('/create', methods=['POST'])
@login_required
def create():
    form = request.form
    target = _target(form.get('target'))
    if not target:
        flash(gettext('Choose one Product or one Project.'), 'danger')
        return redirect(section_url())
    try:
        issued = self_tokens.create(db.session, current_user, name=form.get('token_name', ''),
                                    scopes=form.getlist('scopes'), expiry_days=form.get('expiry_days'), **target)
    except self_tokens.SelfServiceRefusal as exc:
        flash(exc.message, 'danger')
        return redirect(section_url())
    except Exception as exc:        # a database error's parameters can include the new token's hash
        db.session.rollback()
        reference = log_internal_error('SELF_SERVICE_TOKEN_CREATE', exc)
        flash(gettext('The token could not be created (reference %(reference)s).', reference=reference), 'danger')
        return redirect(section_url())
    return no_store(make_response(render_template('my_tokens/created.html', issued=issued,
                                                  back_url=section_url())))


@my_tokens_bp.route('/<int:token_id>/revoke', methods=['POST'])
@login_required
def revoke(token_id):
    """Revoke one of the signed-in person's own self-service tokens; anyone else's reads as not found."""
    try:
        revoked = self_tokens.revoke_own(db.session, current_user, token_id)
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('SELF_SERVICE_TOKEN_REVOKE', exc, gettext('The API token could not be revoked.'))
        return redirect(section_url())
    if revoked:
        flash(gettext('API Token successfully revoked.'), 'success')
    else:
        flash(gettext('API Token not found or already revoked.'), 'warning')
    return redirect(section_url())
