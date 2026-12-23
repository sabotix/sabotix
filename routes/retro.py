"""RETRO-01: the Retroactive actions page -- preview, apply and undo an automatic decision on existing findings.

admin and sec_admin (K2): the decisions it runs (AI false positives, risk acceptance, SLA) are security governance.
The work is in services/retro_service.py; apply and undo run in a background thread after their checks pass here.
"""
from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required

from routes.config import security_config_required
from services import retro_service
from services.scope_options_service import require_offered

retro_bp = Blueprint('config_retro', __name__, url_prefix='/config/retroactive-actions')


def _refusal_message(code):
    if code == 'stale_preview':
        return gettext('The preview is more than %(minutes)s minutes old. Preview again, then apply.',
                       minutes=int(retro_service.PREVIEW_MAX_AGE.total_seconds() // 60))
    if code == 'settings_changed':
        return gettext('The settings changed since the preview. Preview again, then apply.')
    if code == 'count_mismatch':
        return gettext('Type the number of findings shown in the preview to apply it.')
    if code == 'not_previewed':
        return gettext('This preview was already applied or has expired.')
    if code == 'busy':
        return gettext('Another run of this action is in progress. Try again when it finishes.')
    if code == 'not_undoable':
        return gettext('This run has nothing left to undo.')
    if code == 'preview_only':
        return gettext('This action can be previewed only; applying it is not available yet.')
    return gettext('That retroactive action does not exist.')


def _back(kind=None):
    return redirect(url_for('config_retro.index') + (f'#retro-{kind}' if kind else ''))


@retro_bp.route('/')
@login_required
@security_config_required
def index():
    return render_template('config/retroactive_actions.html', cards=retro_service.page_context(user=current_user),
                           no_fix=retro_service.no_fix_card(),
                           max_age_minutes=int(retro_service.PREVIEW_MAX_AGE.total_seconds() // 60))


@retro_bp.route('/<kind>/preview', methods=['POST'])
@login_required
@security_config_required
def preview(kind):
    # SBOM-01 staged first apply: the scope pickers post Project and Environment ids; a kind without a scope ignores them.
    scope = {'project_ids': request.form.getlist('project_ids'),
             'environment_ids': request.form.getlist('environment_ids')}
    # SELECTOR-STD-01: every posted id is asked of the set the page offered (404 unknown or malformed, 403 outside it)
    # before the preview writes a run.
    offered = retro_service.scope_options_for_key(kind, current_user)
    if offered is not None:
        for raw in scope['project_ids']:
            require_offered(offered, 'project', raw)
        for raw in scope['environment_ids']:
            require_offered(offered, 'environment', raw)
    try:
        run = retro_service.preview(kind, current_user, scope=scope)
    except retro_service.RetroRefused as refused:
        flash(_refusal_message(refused.code), 'danger')
        return _back()
    if retro_service.run_scope(run):
        flash(gettext('Preview ready for the chosen scope: %(count)s finding(s) would change.',
                      count=run.eligible_count), 'info')
        return _back(kind)
    flash(gettext('Preview ready: %(count)s finding(s) would change.', count=run.eligible_count), 'info')
    return _back(kind)


@retro_bp.route('/runs/<int:run_id>/apply', methods=['POST'])
@login_required
@security_config_required
def apply(run_id):
    try:
        run = retro_service.start_apply(run_id, current_user, request.form.get('confirm_count'))
    except retro_service.RetroRefused as refused:
        flash(_refusal_message(refused.code), 'danger')
        return _back()
    retro_service.apply_in_background(current_app._get_current_object(), run.id)
    flash(gettext('Applying to %(count)s finding(s). The run history below shows the result.',
                  count=run.eligible_count), 'success')
    return _back(run.kind)


@retro_bp.route('/runs/<int:run_id>/undo', methods=['POST'])
@login_required
@security_config_required
def undo(run_id):
    try:
        run = retro_service.start_undo(run_id, current_user)
    except retro_service.RetroRefused as refused:
        flash(_refusal_message(refused.code), 'danger')
        return _back()
    retro_service.undo_in_background(current_app._get_current_object(), run.id)
    flash(gettext('Undoing the run. Findings a person changed since are left as they are.'), 'success')
    return _back(run.kind)
